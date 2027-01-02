use super::*;

/// Whether `path` is a worker-control route.
pub fn is_worker_control(path: &str) -> bool {
    matches!(path, run_controls::CANCEL | run_controls::RETRY)
}

/// The first offset of `needle` in `haystack`, if any.
pub(crate) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Parse a query string into key/value pairs. A bare key (no
/// `=`) reads as an empty value; `+` is a space (form encoding),
/// and `%XX` sequences decode after that, so a literal `+`
/// arrives as `%2B`.
pub fn parse_query(query: &str) -> Vec<(String, String)> {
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

/// Whether a query repeats a key. The API read policy is one
/// rule everywhere a query is consumed: a duplicate key is a
/// 400, never first- or last-wins. The HTML filter pages keep
/// their lenient fallback parsers; the API routes refuse
/// before those parsers run.
pub fn has_duplicate_query_keys(query: &[(String, String)]) -> bool {
    let mut seen = std::collections::HashSet::new();
    query.iter().any(|(key, _)| !seen.insert(key))
}

pub(crate) fn decode_query_component(value: &str) -> String {
    let plus_as_space = value.replace('+', " ");
    percent_decode_str(&plus_as_space)
        .decode_utf8_lossy()
        .into_owned()
}

/// Percent-encode one query value for a link the dashboard
/// renders: everything but alphanumerics is escaped, so a
/// package, ref, or instance with a colon or a slash survives
/// the round trip. Shared with the notification link line
/// (`crate::notify::item_page_path_review` /
/// `item_page_path_updater`).
pub fn encode_query_value(value: &str) -> String {
    utf8_percent_encode(value, NON_ALPHANUMERIC).to_string()
}

/// One HTTP response: the status, the content type, and the
/// body. Rendered as HTTP/1.1 with `Connection: close` — one
/// request per connection, no keep-alive.
pub struct Response {
    pub status: u16,
    pub reason: &'static str,
    pub content_type: &'static str,
    pub body: String,
    pub allow: Option<&'static str>,
}

impl Response {
    pub fn ok(content_type: &'static str, body: String) -> Self {
        Self {
            status: 200,
            reason: "OK",
            content_type,
            body,
            allow: None,
        }
    }

    /// One JSON error body, built with `serde_json`: a message
    /// carrying a quote or a backslash can never break the shape
    /// (see `service_unavailable`). Every
    /// named error builds its JSON body here, never a hand-written
    /// literal.
    pub fn json_error_body(message: &str) -> String {
        Self::json_error_body_with_kind(message, None)
    }

    /// The JSON error body with a machine-readable `kind` for
    /// the errors a client branches on; `None` serves the
    /// plain `{ "error": "..." }` shape.
    pub fn json_error_body_with_kind(message: &str, kind: Option<ApiErrorKindDto>) -> String {
        serde_json::to_string(&ErrorDto {
            error: message.to_string(),
            kind,
        })
        .expect("error value holds only a string, so serialization cannot fail")
    }

    /// One pretty-JSON dump: the value pretty-serialized, or `{}`
    /// when serialization fails. The item page full-record dumps and
    /// `Response::json` both read it, so the serialize-or-`{}` tail
    /// lives in one place.
    pub fn pretty_json(value: &impl Serialize) -> String {
        serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_string())
    }

    /// One JSON success response: the value pretty-serialized, or
    /// `{}` when serialization fails. Every `/api/*` success arm
    /// answers through here, so the serialize-or-`{}` tail lives
    /// in one place.
    pub fn json(value: &impl Serialize) -> Self {
        Self::ok("application/json", Self::pretty_json(value))
    }

    /// One error constructor. The error shape follows the path,
    /// like `not_found` and `method_not_allowed`: `/api/*` errors
    /// are JSON, page errors are HTML or text. `json` selects the
    /// JSON body (application/json); otherwise `page_body` builds
    /// the page body, sent as text/html when it is HTML, text/plain
    /// otherwise. The page body is a closure called only for page
    /// clients, so a themed error page is never rendered for a
    /// JSON error that would discard it. Every named error
    /// delegates here, so the branch and the page content-type
    /// contract live in one place.
    pub fn error<'a>(
        status: u16,
        reason: &'static str,
        json: bool,
        json_body: &str,
        page_body: impl FnOnce() -> Cow<'a, str>,
    ) -> Self {
        let (content_type, body) = if json {
            ("application/json", format!("{json_body}\n"))
        } else {
            let page_body = page_body();
            if page_body.trim_start().starts_with("<!DOCTYPE html>") {
                ("text/html; charset=utf-8", format!("{page_body}\n"))
            } else {
                ("text/plain; charset=utf-8", format!("{page_body}\n"))
            }
        };
        Self {
            status,
            reason,
            content_type,
            body,
            allow: None,
        }
    }

    pub fn bad_request(json: bool) -> Self {
        Self::error(
            400,
            "Bad Request",
            json,
            &Self::json_error_body("bad request"),
            || "bad request".into(),
        )
    }

    /// A 400 for a query matching more than one item: distinct
    /// from `bad_request`, so an ambiguous lookup is never
    /// confused with a malformed one.
    pub fn ambiguous_item(json: bool) -> Self {
        Self::error(
            400,
            "Bad Request",
            json,
            &Self::json_error_body("ambiguous item"),
            || "ambiguous item".into(),
        )
    }

    /// A 409 for a revision-bound decision whose viewed question no
    /// longer resolves (entry gone, no longer escalated, Hotfix,
    /// or re-escalated with a new unknown): the request conflicts
    /// with the current state, distinct from a plain 400 refusal,
    /// so the UI can say the question is stale instead of implying
    /// the decision itself was rejected. The body carries
    /// `kind: "stale_decision"` for the UI branch. A direct
    /// fingerprint decide for a missing entry is 404 instead —
    /// there is no viewed question to be stale.
    pub fn stale_decision(json: bool) -> Self {
        Self::error(
            409,
            "Conflict",
            json,
            &Self::json_error_body_with_kind(
                "stale decision",
                Some(ApiErrorKindDto::StaleDecision),
            ),
            || "stale decision".into(),
        )
    }

    /// A 409 for a mutation whose effective mode does not match
    /// the store namespace (config flipped without restart):
    /// the decision is refused whole, never recorded into the
    /// wrong namespace or failed as a 500 save error.
    pub fn namespace_mismatch(json: bool) -> Self {
        Self::error(
            409,
            "Conflict",
            json,
            &Self::json_error_body("dry-run namespace mismatch; restart to change mode"),
            || "dry-run namespace mismatch; restart to change mode".into(),
        )
    }

    /// The themed 404 page both 404 constructors answer with
    /// for page requests: the token sheet, lang, viewport,
    /// color-scheme, favicon and skip link like every other
    /// page, never bare HTML.
    pub(crate) fn not_found_page(message: &str) -> String {
        format!(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
             <meta name=\"color-scheme\" content=\"light dark\">{}\
             <title>freshcrab 404 {message}</title><style>{}</style></head>\
             <body>{skip}<main id=\"main\" tabindex=\"-1\"><h1>404 {message}</h1><p><a href=\"/\">back to the queue</a></p></main></body></html>",
            theme::page_head_meta(),
            theme::THEME_CSS,
            skip = theme::SKIP_LINK
        )
    }

    pub fn not_found(json: bool) -> Self {
        Self::error(
            404,
            "Not Found",
            json,
            &Self::json_error_body("no such item"),
            || Self::not_found_page("no such item").into(),
        )
    }

    /// A 404 for an unknown route: distinct from `not_found`, so
    /// a bad path is never confused with a valid lookup that
    /// missed ("no such route" vs "no such item").
    pub fn not_found_route(json: bool) -> Self {
        Self::error(
            404,
            "Not Found",
            json,
            &Self::json_error_body("no such route"),
            || Self::not_found_page("no such route").into(),
        )
    }

    pub fn method_not_allowed(json: bool) -> Self {
        Self::method_not_allowed_with(json, "GET, HEAD", "method not allowed, use GET")
    }

    /// The one 405 constructor: status, body and `Allow`
    /// are decided together here, never by a caller adding
    /// its own `Allow` header beside this one. `allow` is
    /// the route's method list; `message` names the same
    /// methods in prose.
    pub fn method_not_allowed_with(json: bool, allow: &'static str, message: &'static str) -> Self {
        let mut response = Self::error(
            405,
            "Method Not Allowed",
            json,
            &Self::json_error_body(message),
            || message.into(),
        );
        response.allow = Some(allow);
        response
    }

    /// A 405 for a POST-only route: the message names POST, so a
    /// GET against the mutation is never told to use GET.
    pub fn method_not_allowed_post(json: bool) -> Self {
        Self::method_not_allowed_with(json, "POST", "method not allowed, use POST")
    }

    /// A 415 for a mutation whose body is not JSON: the message
    /// names the required content type, so a refused text/plain
    /// body is never confused with a malformed one.
    pub fn unsupported_media_type(json: bool) -> Self {
        Self::error(
            415,
            "Unsupported Media Type",
            json,
            &Self::json_error_body("unsupported media type, use application/json"),
            || "unsupported media type, use application/json".into(),
        )
    }

    /// A 403 for a mutation refused by the auth rule.
    pub fn forbidden(json: bool) -> Self {
        Self::forbidden_message(json, "forbidden")
    }

    /// A 403 whose body names the refusal, for refusals the
    /// operator can act on (the loopback-only rule above all:
    /// a bare "forbidden" on the scope page reads as a bug,
    /// not as a deployment-topology refusal).
    pub fn forbidden_message(json: bool, message: &str) -> Self {
        Self::error(
            403,
            "Forbidden",
            json,
            &Self::json_error_body(message),
            || message.into(),
        )
    }

    /// The named loopback-only refusal for this peer and
    /// presented credential, or None when the request may
    /// proceed: a presented credential fails closed named as
    /// such, a non-loopback peer gets the topology body. The
    /// one decision both hops and every loopback-only handler
    /// share, so the naming cannot drift per route.
    pub fn loopback_only_refusal(
        remote: Option<SocketAddr>,
        authorization: Option<&str>,
        loopback_trusted: bool,
    ) -> Option<Self> {
        // The daemon handlers and the UI proxy edge: no
        // browser sign-in reaches here, so a presented
        // credential is named, as before.
        loopback_only_message(remote, authorization, false, loopback_trusted, false)
            .map(|message| Self::forbidden_message(true, message))
    }

    /// A 500 for a mutation the server could not store: the
    /// detail goes to stderr, never into the response — the store
    /// error can name config content.
    pub fn internal_error(json: bool) -> Self {
        Self::error(
            500,
            "Internal Server Error",
            json,
            &Self::json_error_body("internal error"),
            || "internal error".into(),
        )
    }

    pub fn payload_too_large(json: bool) -> Self {
        Self::error(
            413,
            "Payload Too Large",
            json,
            &Self::json_error_body("request too large"),
            || "request too large".into(),
        )
    }

    pub fn service_unavailable(json: bool, message: &str) -> Self {
        Self::error(
            503,
            "Service Unavailable",
            json,
            &Self::json_error_body(message),
            || message.into(),
        )
    }

    pub fn render(&self) -> String {
        self.render_head_only(false)
    }

    /// Render with the body stripped for a HEAD request:
    /// the GET `Content-Length` stays, no body bytes follow.
    /// The one place the daemon strips, for routed answers
    /// and parse refusals alike.
    pub fn render_head_only(&self, head_only: bool) -> String {
        let allow = self
            .allow
            .map(|allow| format!("Allow: {allow}\r\n"))
            .unwrap_or_default();
        let body = if head_only { "" } else { &self.body };
        format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{allow}Connection: close\r\n\r\n{}",
            self.status,
            self.reason,
            self.content_type,
            self.body.len(),
            body
        )
    }
}

/// Write one response to a stream. Generic over `Write` so tests
/// capture the bytes instead of binding a socket.
pub(crate) fn respond<W: Write>(writer: &mut W, response: &Response, head_only: bool) {
    let _ = writer.write_all(response.render_head_only(head_only).as_bytes());
    let _ = writer.flush();
}

/// How a mutation was authorized, for the audit line. The
/// token value itself is never logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutationAuth {
    Loopback,
    Token,
}

impl MutationAuth {
    pub fn label(self) -> &'static str {
        match self {
            MutationAuth::Loopback => "loopback",
            MutationAuth::Token => "token",
        }
    }
}

/// The bearer token an `Authorization` header carries, if it is
/// exactly `Bearer <token>` with a plausible token shape. Any
/// other shape is no token, never a guess.
pub fn bearer_token(authorization: Option<&str>) -> Option<&str> {
    let value = authorization?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") || !token_shape(token, 512) {
        return None;
    }
    Some(token)
}

/// The one token shape: ASCII printable, no whitespace. A
/// browser header value is a ByteString, so a non-ASCII token
/// the daemon accepted could never be presented through the
/// interactive-review form; the charset refuses it at startup
/// instead of trapping the deployment.
pub(crate) fn token_shape(token: &str, max: usize) -> bool {
    !token.is_empty() && token.len() <= max && token.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Whether a configured mutation token is acceptable: 32-512
/// ASCII printable characters, no whitespace. A weak or
/// malformed configured token fails startup, never silently
/// authorizes.
pub fn valid_mutation_token(token: &str) -> bool {
    token.len() >= 32 && token_shape(token, 512)
}

/// The mutation token from the environment:
/// `FRESHCRAB_API_TOKEN`, or `FRESHCRAB_API_TOKEN_FILE` naming
/// a file whose trimmed contents are the token. Both set, an
/// unreadable file, or an invalid token is an error — the
/// daemon fails closed at startup rather than serving
/// mutations under a token the operator did not intend.
pub fn mutation_token_from_env() -> Result<Option<String>, String> {
    let direct = env_string("FRESHCRAB_API_TOKEN")?;
    let file = env_string("FRESHCRAB_API_TOKEN_FILE")?;
    mutation_token_from(direct.as_deref(), file.as_deref())
}

/// One environment variable as a string: unset is `None`, a
/// set-but-non-UTF-8 value is an error, never silently unset.
pub(crate) fn env_string(name: &str) -> Result<Option<String>, String> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name} is not valid UTF-8")),
    }
}

pub(crate) fn mutation_token_from(
    direct: Option<&str>,
    file: Option<&str>,
) -> Result<Option<String>, String> {
    let token = match (direct, file) {
        (Some(_), Some(_)) => {
            return Err(
                "FRESHCRAB_API_TOKEN and FRESHCRAB_API_TOKEN_FILE are both set".to_string(),
            );
        }
        (Some(token), None) => Some(token.to_string()),
        (None, Some(path)) => Some(
            std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read FRESHCRAB_API_TOKEN_FILE: {e}"))?
                .trim()
                .to_string(),
        ),
        (None, None) => None,
    };
    match token {
        Some(token) if valid_mutation_token(&token) => Ok(Some(token)),
        Some(_) => Err(
            "mutation token must be 32-512 ASCII printable characters with no whitespace"
                .to_string(),
        ),
        None => Ok(None),
    }
}

/// The loopback-only 403 body, shared by the daemon
/// handlers and the UI proxy edge so both hops explain the
/// same refusal the same way.
pub const LOOPBACK_ONLY_MESSAGE: &str = "loopback only: this endpoint requires a loopback connection to the UI (a host-loopback published container port counts); a signed-in remote or LAN connection does not open it; bridge deployments need the daemon token configured in both processes";

/// A generic mutation (priority/decide/review-decide) whose
/// server-side token the daemon does not validate: a
/// configuration mismatch, not a topology refusal, so it
/// never borrows the loopback-only wording.
pub const MUTATION_TOKEN_CONFIG_MESSAGE: &str = "server token mismatch: the daemon does not advertise token validation for the UI server token; set FRESHCRAB_API_TOKEN to the same value in both the daemon and UI processes or neither";

/// Loopback caller attested at the UI edge, but no daemon
/// token to attest it across the bridge hop.
pub const LOOPBACK_TOKEN_CONFIG_MESSAGE: &str = "server token mismatch: this loopback-only endpoint needs the same FRESHCRAB_API_TOKEN value in both the daemon and UI processes to attest the loopback caller across the container bridge";

/// The credential-presented loopback-only 403 body, shared
/// by the daemon handlers and the UI proxy edge.
pub const LOOPBACK_ONLY_CREDENTIAL_MESSAGE: &str = "loopback only: this endpoint does not accept a browser credential; remove the Authorization header and use a loopback connection to the UI (a host-loopback published container port counts)";

/// A legacy UI proxy cannot send the update-check protocol
/// header; name the upgrade instead of the topology rule.
pub const UPDATE_CHECK_PROTOCOL_MESSAGE: &str =
    "update-check protocol header missing or invalid: upgrade the UI proxy";

/// A legacy UI proxy cannot send the scope protocol header;
/// name the upgrade instead of the topology rule.
pub const SCOPE_PROTOCOL_MESSAGE: &str =
    "scope protocol header missing or invalid: upgrade the UI proxy";

/// Worker-control protocol counterpart of the scope
/// protocol message.
pub const WORKER_CONTROL_PROTOCOL_MESSAGE: &str =
    "worker-control protocol header missing or invalid: upgrade the UI proxy";

/// The cross-origin update-check parse refusal, named at
/// both hops instead of a bare "forbidden".
pub const CROSS_ORIGIN_UPDATE_CHECK_MESSAGE: &str = "cross-origin update check refused: update-check requires a same-origin request to the loopback UI";

/// The canonical form of an IP for peer comparison: an
/// IPv4-mapped IPv6 address (`::ffff:127.0.0.1`, as a
/// dual-stack bind reports IPv4 peers) unwraps to its IPv4
/// form and everything else is itself, so a listed peer and
/// a presented peer compare equal across the mapped spelling.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

/// Whether an IP is loopback, counting the IPv4-mapped form
/// a dual-stack bind reports for IPv4 peers
/// (`::ffff:127.0.0.1`): `IpAddr::is_loopback` is false for
/// the mapped form, which would refuse a genuinely local
/// browser as a remote peer.
pub fn ip_is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(addr) => addr.is_loopback(),
        IpAddr::V6(addr) => {
            addr.is_loopback()
                || addr
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| mapped.is_loopback())
        }
    }
}

/// Whether a peer address is a loopback peer (unknown is not).
pub fn is_loopback_peer(remote: Option<SocketAddr>) -> bool {
    remote.is_some_and(|addr| ip_is_loopback(addr.ip()))
}

/// The peer daemon authorization may attest: forwarded
/// headers void the raw-loopback shape at this hop too.
pub fn attested_peer(request: &HttpRequest, remote: Option<SocketAddr>) -> Option<SocketAddr> {
    if request.forwarded_present {
        None
    } else {
        remote
    }
}

/// Whether a mutation request is authorized at the daemon.
/// A presented `Authorization` header must validate against
/// the configured mutation token even on a loopback peer:
/// the UI forwards its server-side token over its own
/// loopback hop, so loopback must never launder a wrong
/// token — or any token when none is configured. Without a
/// presented header, a loopback peer authorizes and every
/// other peer (unknown included) is refused. Fail-closed on
/// every other shape.
pub fn mutation_authorized(
    remote: Option<SocketAddr>,
    authorization: Option<&str>,
    configured_token: Option<&str>,
) -> Option<MutationAuth> {
    if authorization.is_some() {
        let presented = bearer_token(authorization)?;
        let configured = configured_token?;
        return crate::digest::constant_time_eq(presented.as_bytes(), configured.as_bytes())
            .then_some(MutationAuth::Token);
    }
    is_loopback_peer(remote).then_some(MutationAuth::Loopback)
}

/// The generic-mutation refusal at the daemon: a presented
/// bearer that does not validate is a server-token mismatch
/// and is named as such; no credential from a non-loopback
/// peer keeps the plain forbidden.
pub fn mutation_refusal(authorization: Option<&str>, configured_token: Option<&str>) -> Response {
    if authorization.is_some_and(|value| bearer_token(Some(value)).is_some())
        && !matches!(
            mutation_authorized(None, authorization, configured_token),
            Some(MutationAuth::Token)
        )
    {
        Response::forbidden_message(true, MUTATION_TOKEN_CONFIG_MESSAGE)
    } else {
        Response::forbidden(true)
    }
}

/// Whether a loopback-only daemon route may proceed: a
/// loopback peer presenting no credential (host-network
/// shape), or the UI proxy attesting a loopback caller it
/// already validated (loopback peer at the UI edge, CSRF on
/// mutations) with the server-side bearer token plus the
/// route protocol header (bridge shape, where neither hop
/// peer is loopback). The token is the attestation
/// credential: any holder is indistinguishable from the
/// UI, so it stays server-side (daemon + UI) and never
/// reaches a browser. A presented credential that is not
/// that attestation fails closed in the handlers.
pub fn loopback_only_attested(
    remote: Option<SocketAddr>,
    authorization: Option<&str>,
    configured_token: Option<&str>,
    protocol_ok: bool,
) -> bool {
    if authorization.is_none() {
        return is_loopback_peer(remote);
    }
    protocol_ok
        && matches!(
            mutation_authorized(remote, authorization, configured_token),
            Some(MutationAuth::Token)
        )
}

/// The shared loopback-only attestation refusal ladder:
/// None when attested, the protocol message when the
/// configured token arrived without its route protocol
/// header, otherwise the topology/credential refusal.
/// Scope, update-check and worker-control all decide here.
pub fn loopback_only_attestation_refusal(
    remote: Option<SocketAddr>,
    authorization: Option<&str>,
    configured_token: Option<&str>,
    protocol_ok: bool,
    protocol_message: &'static str,
    method_ok: bool,
) -> Option<Response> {
    if loopback_only_attested(remote, authorization, configured_token, protocol_ok) {
        return None;
    }
    if authorization.is_some()
        && matches!(
            mutation_authorized(remote, authorization, configured_token),
            Some(MutationAuth::Token)
        )
    {
        // Method advice outranks protocol advice: a
        // wrong-method request hears 405 from the handler.
        return method_ok.then(|| Response::forbidden_message(true, protocol_message));
    }
    // A presented bearer that is not the configured server
    // token (or any bearer when none is configured) is a
    // server-token mismatch, named as such at this refusal
    // layer instead of borrowing the topology wording. A
    // non-bearer credential keeps the credential refusal.
    if authorization.is_some_and(|value| bearer_token(Some(value)).is_some()) {
        return Some(Response::forbidden_message(
            true,
            LOOPBACK_TOKEN_CONFIG_MESSAGE,
        ));
    }
    Response::loopback_only_refusal(remote, authorization, false)
}

/// Parse one mutation body as its strict request struct — the
/// one parser every mutation handler (priority, decide,
/// review-decide, scope, update-check, worker-control) uses:
/// unknown and duplicate fields refuse (`deny_unknown_fields`
/// on the request structs, duplicate rejection in struct
/// deserialization) instead of dropping or last-wins through
/// a `Value` parse. Struct deserialization also accepts
/// positional arrays; the wire shape is an object.
pub(crate) fn parse_mutation_body<T: serde::de::DeserializeOwned>(body: &[u8]) -> Option<T> {
    if !body.trim_ascii_start().starts_with(b"{") {
        return None;
    }
    serde_json::from_slice(body).ok()
}

/// Parse the priority body: `{"handle": ..., "priority": ...}`
/// with both fields present strings and no other field.
/// Anything else — malformed JSON, missing, mistyped,
/// unknown or duplicate fields — is a 400, never a guess.
pub(crate) fn parse_priority_body(body: &[u8]) -> Option<(String, String)> {
    let request: PriorityRequest = parse_mutation_body(body)?;
    Some((request.handle, request.priority))
}

/// Whether a `Content-Type` header value names JSON: the media
/// type before any `;` parameters, case-insensitive. A missing
/// header is not JSON.
pub fn is_json_content_type(value: Option<&str>) -> bool {
    value.is_some_and(|value| {
        value
            .split(';')
            .next()
            .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
    })
}

/// The default priority of the item a handle names, if any: an
/// updater entry by package, or a review record by reference —
/// the one lookup both the live queue and the published snapshot
/// answer, so the two sources cannot disagree on what a handle
/// means.
pub(crate) fn priority_default_for(
    handle: &str,
    entries: &[QueueEntry],
    reviews: &[ReviewRecord],
) -> Option<Priority> {
    entries
        .iter()
        .find(|entry| entry.package == handle)
        .map(|entry| entry.kind.default_priority())
        .or_else(|| {
            let identity = identity_reference(handle);
            reviews
                .iter()
                .find(|record| identity_reference(&record.reference) == identity)
                .map(|record| {
                    if record.hotfix {
                        Priority::Hotfix
                    } else {
                        Priority::Routine
                    }
                })
        })
}

/// The priority mutation: `POST /api/priority
/// {handle, priority}` stores a priority override through the
/// same `config::set_priority_override` the CLI uses — one path,
/// not two. Auth runs before the body is parsed: loopback
/// without a presented header, or the configured bearer token,
/// else 403 + log. After auth, a POST whose
/// `Content-Type` is not `application/json` is refused with 415,
/// before the body is parsed: a cross-origin text/plain body can
/// never land the mutation. The handle is looked up against the
/// live queue first — a handle added by the current cycle is
/// known, one decided away this cycle is not — with the
/// published snapshot as the fallback only while a cycle holds
/// the queue lock. The response is
/// `{handle, priority, effective}` after read-back, plus the
/// next-cycle bound; a handle matching no current item warns,
/// never refuses. Each adjustment is logged to stderr (handle,
/// old → new effective priority, remote address). A store
/// failure is a 500 with the detail
/// on stderr, never in the response — the store error can name
/// config content.
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_priority(
    request: &HttpRequest,
    snapshot: &QueueSnapshot,
    queue: &Mutex<Queue>,
    config: &Config,
    config_path: &str,
    remote: Option<SocketAddr>,
    mutation_token: Option<&str>,
) -> Response {
    let remote_str = remote
        .map(|addr| addr.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let Some(auth) = mutation_authorized(
        attested_peer(request, remote),
        request.authorization.as_deref(),
        mutation_token,
    ) else {
        audit_log(format!(
            "freshcrab-api: refused priority mutation from {remote_str} (mutation not authorized)"
        ));
        return mutation_refusal(request.authorization.as_deref(), mutation_token);
    };
    if !is_json_content_type(request.content_type.as_deref()) {
        audit_log(format!(
            "freshcrab-api: refused priority mutation from {remote_str} (content type is not application/json)"
        ));
        return Response::unsupported_media_type(true);
    }
    let Some((handle, word)) = parse_priority_body(&request.body) else {
        return Response::bad_request(true);
    };
    let Some(priority) = Priority::parse(&word) else {
        return Response::bad_request(true);
    };
    if !valid_override_handle(&handle) {
        return Response::bad_request(true);
    }
    // The handle's current item, if any: the live queue first —
    // a handle added by the current cycle is known, and one
    // decided away this cycle is not — with the published
    // snapshot as the fallback only while a cycle holds the
    // queue lock. The old effective priority is the
    // pre-mutation one for that item; a handle with no current
    // item has no old effective, only a previous override (or
    // none).
    let default = match queue.try_lock() {
        Ok(live) => priority_default_for(&handle, live.entries(), live.reviews()),
        Err(TryLockError::Poisoned(poisoned)) => {
            let live = poisoned.into_inner();
            priority_default_for(&handle, live.entries(), live.reviews())
        }
        Err(TryLockError::WouldBlock) => {
            priority_default_for(&handle, &snapshot.entries, &snapshot.reviews)
        }
    };
    let unknown = default.is_none();
    let old = match default {
        Some(default) => config
            .effective_priority(&handle, default)
            .as_str()
            .to_string(),
        None => config
            .priority_override(&handle)
            .map(|priority| priority.as_str().to_string())
            .unwrap_or_else(|| "none".to_string()),
    };
    let stored = match set_priority_override(std::path::Path::new(config_path), &handle, priority) {
        Ok(stored) => stored,
        Err(e) => {
            audit_detail(format!(
                "priority update failed for {}: {}",
                sanitize_for_log(&handle),
                sanitize_for_log(&e.to_string())
            ));
            return Response::internal_error(true);
        }
    };
    // The override wins, so the read-back confirmation inside
    // `set_priority_override` is the effective confirmation:
    // the handle now dispatches as the stored priority.
    audit_log_success(format!(
        "freshcrab-api: priority {}: {old} -> {} from {remote_str} via {}{}",
        sanitize_for_log(&handle),
        stored.as_str(),
        auth.label(),
        if unknown {
            " (unknown handle: no current item matches)"
        } else {
            ""
        }
    ));
    let body = PriorityResponse {
        handle,
        priority: stored.as_str().to_string(),
        effective: stored.as_str().to_string(),
        next_cycle_within_secs: config.planner.poll_interval_seconds,
        warning: unknown.then(|| "no current item matches this handle".to_string()),
    };
    Response::json(&body)
}

/// One required body field: a non-empty string.
/// Whitespace-only is empty: a decision with no text in it
/// records nothing.
pub(crate) fn required_body_field(value: String) -> Option<String> {
    (!value.trim().is_empty()).then_some(value)
}

/// One optional body field that, when presented, must be a
/// non-empty string: presented-but-empty is malformed, never
/// the absent field.
pub(crate) fn optional_required_body_field(value: Option<String>) -> Option<Option<String>> {
    match value {
        None => Some(None),
        Some(value) => required_body_field(value).map(Some),
    }
}

/// The opaque per-question revision binding an
/// interactive-review decision to the displayed question:
/// the random token minted with the handoff record (see
/// `HandoffRecord::decision_revision`), never a digest of
/// the fingerprint, evidence or any other field — the
/// served record withholds or scrubs those, and a
/// deterministic digest would let readers confirm guesses
/// about the withheld content. A replacement handoff is a
/// new record with a new revision, so a stale submission
/// refuses instead of answering a question nobody read.
/// `None` when the record carries no revision (written
/// before the field existed): no decision actions bind
/// until it re-escalates.
pub(crate) fn decision_revision_of(entry: &QueueEntry) -> Option<String> {
    let revision = &entry.handoff.as_ref()?.decision_revision;
    (!revision.trim().is_empty()).then(|| revision.clone())
}

/// Whether a presented revision binds this entry's
/// displayed question: digest comparison, so a wrong
/// revision leaks no prefix timing.
pub(crate) fn decision_binding_matches(presented: &str, entry: &QueueEntry) -> bool {
    decision_revision_of(entry).is_some_and(|expected| {
        crate::digest::constant_time_eq(presented.as_bytes(), expected.as_bytes())
    })
}

/// The opaque per-question revision binding an
/// interactive-review decision to one escalated review
/// record's displayed question: the random token `escalate`
/// minted (see `ReviewRecord::escalation_revision`), never
/// a digest of the reason, question or fingerprint. `None`
/// when the record does not need manual handling (escalated
/// or inconclusive) or carries no revision
/// — no decision actions bind. A stale page whose record
/// re-escalated (a fresh revision) or moved out of
/// escalated resolves to no binding and refuses as a stale
/// question instead of terminalizing the new state.
pub fn review_decision_revision(record: &ReviewRecord) -> Option<String> {
    if !record.needs_manual_handling() {
        return None;
    }
    record
        .escalation_revision
        .clone()
        .filter(|revision| !revision.trim().is_empty())
}

/// Whether a presented revision binds this record's
/// displayed question: digest comparison, so a wrong
/// revision leaks no prefix timing.
pub(crate) fn review_decision_binding_matches(presented: &str, record: &ReviewRecord) -> bool {
    review_decision_revision(record).is_some_and(|expected| {
        crate::digest::constant_time_eq(presented.as_bytes(), expected.as_bytes())
    })
}

/// The one binding a decide body carries: exactly one, by
/// construction from parsing through resolution. The revision form
/// resolves to the raw fingerprint under the queue lock; the
/// resolved value travels beside the binding, never replaces
/// it, so the response can echo the binding the caller
/// presented and never the raw fingerprint a revision resolved to.
pub(crate) enum DecideBinding {
    /// The CLI form: the raw handoff fingerprint.
    Fingerprint(String),
    /// The interactive-review form: the opaque per-question
    /// revision of the viewed question.
    DecisionRevision(String),
}

/// The parsed decide body (see `parse_decide_body`).
pub(crate) struct DecideBody {
    pub(crate) package: String,
    /// The entry instance the decision binds to. Required with
    /// the revision binding (the form names the viewed entry);
    /// optional with the raw fingerprint (the CLI form).
    pub(crate) instance: Option<String>,
    pub(crate) binding: DecideBinding,
    pub(crate) decision: String,
    pub(crate) decided_by: String,
    pub(crate) review_event_id: Option<String>,
    pub(crate) snapshot_hash: Option<String>,
}

/// Parse the decide body: `{"package", "decision",
/// "decided_by"}` plus exactly one binding — `"fingerprint"`
/// (the CLI form) or `"decision_revision"` (the
/// interactive-review form) — and the optional
/// approval-evidence pair `{"review_event_id",
/// "snapshot_hash"}`. Required fields must be present
/// non-empty strings; both bindings or neither is malformed;
/// the optional pair travels together (one without the other
/// is malformed, like the CLI's refusal), and a
/// present-but-null or mistyped optional field is malformed
/// too. Unknown fields — a presented `fingerprint_hash`
/// whatever its value included: it is not a binding this
/// endpoint honors, so dropping it would record the decision
/// under a different binding than the one presented — and
/// duplicate fields refuse in the strict struct parse.
/// Anything else — malformed JSON, a missing or mistyped
/// required field — is a 400, never a guess.
pub(crate) fn parse_decide_body(body: &[u8]) -> Option<DecideBody> {
    let request: DecideRequest = parse_mutation_body(body)?;
    let DecideRequest {
        package,
        instance,
        fingerprint,
        decision_revision,
        decision,
        decided_by,
        review_event_id,
        snapshot_hash,
    } = request;
    let package = required_body_field(package)?;
    let fingerprint = optional_required_body_field(fingerprint)?;
    let decision_revision = optional_required_body_field(decision_revision)?;
    let binding = match (fingerprint, decision_revision) {
        (Some(fingerprint), None) => DecideBinding::Fingerprint(fingerprint),
        (None, Some(revision)) => DecideBinding::DecisionRevision(revision),
        _ => return None,
    };
    // The instance may be the empty string (the default
    // instance), so it parses as an optional string, not a
    // required non-empty field. A revision-bound decide must name
    // it: the revision alone does not say which instance's entry
    // was viewed.
    if matches!(binding, DecideBinding::DecisionRevision(_)) && instance.is_none() {
        return None;
    }
    let decision = required_body_field(decision)?;
    let decided_by = required_body_field(decided_by)?;
    if review_event_id.is_some() != snapshot_hash.is_some() {
        return None;
    }
    Some(DecideBody {
        package,
        instance,
        binding,
        decision,
        decided_by,
        review_event_id,
        snapshot_hash,
    })
}

/// The decisions interface: `POST /api/decide
/// {package, instance?, fingerprint | decision_revision,
/// decision, decided_by, review_event_id?, snapshot_hash?}`
/// records a human decision through the exact CLI `decide`
/// sequence — the same `HandoffDecision`, the same graduation
/// branch (`record_graduation_decision_for`, raw-fingerprint
/// binding only) and handoff branch
/// (`record_handoff_decision_outcome_for`), the same save after
/// a successful act — no new decision kinds, no second path.
/// The act runs on the daemon queue when no cycle holds it, else
/// through the coordinated disk path with the binding
/// re-validated on every attempt, so a decide lands during a
/// cycle instead of refusing for its whole length; the daemon's
/// next save merges it and the touched entry is overlaid onto
/// the published snapshot, so the next GET reads the decision
/// back. Auth runs before the body is parsed: loopback
/// without a presented header, or the configured bearer token,
/// else 403 + log. After auth, a POST whose `Content-Type` is
/// not `application/json` is refused with 415, before the body
/// is parsed. The response names the outcome the CLI reports —
/// `unparked`, `testing-review-approved`, `forward-approved`,
/// `recorded`, `graduated`, `graduation-recorded` (in dry-run on
/// the shadow store: `recorded-shadow` / `graduated-shadow` /
/// `graduation-recorded-shadow`, recorded in the preview fork
/// only; a namespace mismatch — config flipped without restart —
/// is 409 and records nothing) — plus whether it was recorded
/// and the next-cycle bound. A direct fingerprint
/// decide for a package with nothing to decide on is 404; a
/// revision-bound decide whose viewed entry no longer resolves
/// is 409 `stale decision` (the question changed since it was
/// viewed, not a missing package). A decision the recorders
/// refuse (Hotfix, fingerprint mismatch, already graduated, not
/// eligible) is 400 with the reason on stderr, never in the
/// response. Each decision is logged to stderr (package,
/// decision, outcome, remote address). A store failure is a 500
/// with the detail on stderr, never in the response.
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_decide(
    request: &HttpRequest,
    queue: &Mutex<Queue>,
    queue_path: &str,
    published: &ArcSwap<PublishedState>,
    config: &Config,
    dry_run_override: Option<bool>,
    remote: Option<SocketAddr>,
    mutation_token: Option<&str>,
) -> Response {
    let remote_str = remote
        .map(|addr| addr.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let Some(auth) = mutation_authorized(
        attested_peer(request, remote),
        request.authorization.as_deref(),
        mutation_token,
    ) else {
        audit_log(format!(
            "freshcrab-api: refused decide mutation from {remote_str} (mutation not authorized)"
        ));
        return mutation_refusal(request.authorization.as_deref(), mutation_token);
    };
    if !is_json_content_type(request.content_type.as_deref()) {
        audit_log(format!(
            "freshcrab-api: refused decide mutation from {remote_str} (content type is not application/json)"
        ));
        return Response::unsupported_media_type(true);
    }
    let Some(DecideBody {
        package,
        instance,
        binding,
        decision,
        decided_by,
        review_event_id,
        snapshot_hash,
    }) = parse_decide_body(&request.body)
    else {
        return Response::bad_request(true);
    };
    // The effective dry-run is the daemon loop's formula
    // (override-or-config); the store namespace is authority:
    // dry-run records into the shadow fork, never live.
    let dry_run = DryRun::new(effective_dry_run(dry_run_override, config.dry_run));
    let revision_bound = matches!(binding, DecideBinding::DecisionRevision(_));
    // The published snapshot is the viewed state the revision
    // was minted for. When it already shows a replaced question
    // (the cycle re-escalated in memory and published), the
    // viewed revision refuses here instead of validating
    // against the older disk row and landing a decision the
    // merge would have to suppress. A snapshot without the
    // entry says nothing; the act's own validation decides.
    if let DecideBinding::DecisionRevision(revision) = &binding
        && let Some(snapshot) = published.load().snapshot.clone()
        && let Some(instance) = instance.as_deref()
    {
        // Exact-instance rows first, then the work-item match:
        // a restamped row is still this entry, and the viewed
        // revision refuses when no candidate binds it.
        let candidates = snapshot_entry_candidates(&snapshot, &package, instance);
        if !candidates.is_empty()
            && !candidates.iter().any(|entry| {
                entry.status == "escalated"
                    && entry.kind != UpdateKind::Hotfix
                    && decision_binding_matches(revision, entry)
            })
        {
            return Response::stale_decision(true);
        }
    }
    let target_desc = format!("decide for {}", sanitize_for_log(&package));
    let act_package = package.clone();
    let act_instance = instance.clone();
    let act_decision = decision.clone();
    let act_decided_by = decided_by.clone();
    let act_review_event_id = review_event_id.clone();
    let act_snapshot_hash = snapshot_hash.clone();
    let testing_graduate_after = config.testing_graduate_after;
    let result = coordinated_mutation(
        queue,
        queue_path,
        published,
        config,
        &dry_run,
        &target_desc,
        |locked| {
            // A revision-bound decide resolves against the current
            // handoff on the queue this attempt holds: the revision
            // must bind the exact escalation the reviewer saw, so a
            // stale page (the entry gone, no longer escalated, or
            // re-escalated with a new unknown) is a 409 stale
            // decision, never a decision recorded against a
            // question nobody read. The raw fingerprint stays
            // daemon-side from here on.
            let (fingerprint, decision_revision) = match &binding {
                DecideBinding::Fingerprint(fingerprint) => (fingerprint.clone(), None),
                DecideBinding::DecisionRevision(revision) => {
                    let instance = act_instance.as_deref().unwrap_or_default();
                    let resolved = locked.entries().iter().find_map(|entry| {
                        (entry.package == act_package
                            && entry.instance == instance
                            && entry.status == "escalated"
                            && entry.kind != UpdateKind::Hotfix
                            && decision_binding_matches(revision, entry))
                        .then_some(entry.handoff.as_ref())
                        .flatten()
                        .map(|handoff| handoff.fingerprint.clone())
                    });
                    match resolved {
                        Some(fingerprint) => (fingerprint, Some(revision.clone())),
                        None => return Err(Response::stale_decision(true)),
                    }
                }
            };
            let record = HandoffDecision::new(
                &fingerprint,
                &act_decision,
                &act_decided_by,
                act_review_event_id.clone(),
                act_snapshot_hash.clone(),
            );
            // Nothing to decide on: no entry for the named
            // (package, instance) and no held forward answering the
            // fingerprint — 404, like the item lookup, instead of
            // the recorder's no-entry 400. A Hotfix entry still
            // counts as present here so it reaches the recorder's
            // 400, not 404.
            let batch_decide = fingerprint == format!("batch:{act_package}")
                && locked.batch(&act_package).is_some();
            let decidable = batch_decide
                || locked.entries().iter().any(|entry| {
                    entry.package == act_package
                        && act_instance
                            .as_deref()
                            .is_none_or(|instance| entry.instance == instance)
                })
                || locked.reviews().iter().any(|record| {
                    record.matches_instance_selector(act_instance.as_deref())
                        && record.answers_forward_decision(&act_package, &fingerprint)
                });
            if !decidable {
                return Err(Response::not_found(true));
            }
            // The CLI decide sequence, verbatim: a graduation
            // fingerprint takes the graduation branch, anything
            // else the handoff branch — including the forward
            // fallback inside the recorder, whose outcome names
            // the target.
            let outcome = if decision_revision.is_none() && batch_decide {
                // A batched coordinated release: hold, retry,
                // file-partial, approve-testing or waive-nits on the batch
                // record, the CLI batch decide verbatim.
                match locked.record_batch_decision(
                    &act_package,
                    &act_decision,
                    &record.decided_by,
                    &dry_run,
                ) {
                    Ok(()) => {
                        if dry_run.enabled() {
                            "batch-recorded-shadow"
                        } else {
                            "batch-recorded"
                        }
                    }
                    Err(e) => {
                        audit_detail(format!(
                            "decide failed for {}: {}",
                            sanitize_for_log(&act_package),
                            sanitize_for_log(&e.to_string())
                        ));
                        return Err(Response::bad_request(true));
                    }
                }
            } else if decision_revision.is_none()
                && fingerprint == testing_graduation_fingerprint_for(&act_package)
            {
                match locked.record_graduation_decision_for(
                    &act_package,
                    act_instance.as_deref(),
                    record,
                    testing_graduate_after,
                    &dry_run,
                ) {
                    Ok(graduated) => {
                        if dry_run.enabled() {
                            if act_decision.trim().eq_ignore_ascii_case("approve") {
                                "graduated-shadow"
                            } else {
                                "graduation-recorded-shadow"
                            }
                        } else if graduated {
                            "graduated"
                        } else {
                            "graduation-recorded"
                        }
                    }
                    Err(e) => {
                        audit_detail(format!(
                            "decide failed for {}: {}",
                            sanitize_for_log(&act_package),
                            sanitize_for_log(&e.to_string())
                        ));
                        return Err(Response::bad_request(true));
                    }
                }
            } else {
                match locked.record_handoff_decision_outcome_for(
                    &act_package,
                    act_instance.as_deref(),
                    record,
                    &dry_run,
                ) {
                    Ok(outcome) => {
                        if dry_run.enabled() {
                            "recorded-shadow"
                        } else {
                            outcome.label()
                        }
                    }
                    Err(e) => {
                        audit_detail(format!(
                            "decide failed for {}: {}",
                            sanitize_for_log(&act_package),
                            sanitize_for_log(&e.to_string())
                        ));
                        return Err(Response::bad_request(true));
                    }
                }
            };
            Ok(((outcome.to_string(), fingerprint, decision_revision), true))
        },
    );
    let ((outcome, fingerprint, decision_revision), disk) = match result {
        Ok(done) => done,
        Err(response) => return response,
    };
    // The save landed (live, or the shadow fork in dry-run):
    // overlay the touched rows onto the published snapshot so
    // the next GET reads the decision back instead of the
    // pre-decision publication.
    if let Some((before, after)) = &disk {
        overlay_published_entry(published, before, after, &package, instance.as_deref());
        // A forward-approved decide lands on a review
        // record, not an entry: overlay that record too.
        for record in after.reviews.iter().filter(|record| {
            record.matches_instance_selector(instance.as_deref())
                && record.answers_forward_decision(&package, &fingerprint)
        }) {
            overlay_published_record(
                published,
                before,
                after,
                &record.instance.clone(),
                &record.reference.clone(),
            );
        }
    }
    let recorded = true;
    audit_log_success(format!(
        "freshcrab-api: decide {}: {} ({outcome}) from {remote_str} via {}",
        sanitize_for_log(&package),
        sanitize_for_log(&decision),
        auth.label()
    ));
    // Echo the binding the caller presented, never the raw
    // fingerprint a revision-bound decide resolved to.
    let (fingerprint, decision_revision) = if revision_bound {
        (None, decision_revision)
    } else {
        (Some(fingerprint), None)
    };
    Response::json(&DecideResponse {
        package,
        fingerprint,
        decision_revision,
        decision,
        decided_by,
        outcome,
        recorded,
        dry_run: dry_run.enabled(),
        next_cycle_within_secs: config.planner.poll_interval_seconds,
    })
}

/// Parse the review-decide body: `{"instance", "reference",
/// "decision", "decision_revision"?}` with the first three
/// present non-empty strings. The revision is the
/// interactive-review binding; absent keeps the CLI-shaped
/// direct decide, presented-but-empty or null is malformed.
/// Unknown fields — a presented `fingerprint_hash` whatever
/// its value included: it is not a binding this endpoint
/// honors, so dropping it would record a terminal decision
/// without the binding the caller presented — and duplicate
/// fields refuse in the strict struct parse. Anything else —
/// malformed JSON, missing or mistyped fields — is a 400,
/// never a guess.
pub(crate) fn parse_review_decide_body(
    body: &[u8],
) -> Option<(String, String, String, Option<String>)> {
    let request: ReviewDecideRequest = parse_mutation_body(body)?;
    let ReviewDecideRequest {
        instance,
        reference,
        decision,
        decision_revision,
    } = request;
    let revision = optional_required_body_field(decision_revision)?;
    Some((
        required_body_field(instance)?,
        required_body_field(reference)?,
        required_body_field(decision)?,
        revision,
    ))
}

/// The decisions interface for review records: `POST
/// /api/review-decide {instance, reference, decision,
/// decision_revision?}` records a human decision through the
/// exact `--review-decide` sequence — the same
/// `ReviewQueue::record_human_decision` the CLI uses, the same
/// save after a successful record, and the published snapshot
/// refreshed after the save, so the next GET reads the decision
/// back. During a cycle the act lands through the coordinated
/// disk path with the binding re-validated per attempt, like
/// `handle_decide`. The decision must be one of `approved` /
/// `declined` / `dismissed` (the recorder's vocabulary);
/// anything else is a 400, and a record that does not exist is
/// a 404, like the CLI's "no review record" exit. Auth,
/// content type, and the audit line follow the decide endpoint.
/// `record_human_decision` mutates the store it is given, so
/// dry-run calls it only on the shadow fork; a namespace
/// mismatch (config flipped without restart) is 409 and
/// records nothing.
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_review_decide(
    request: &HttpRequest,
    queue: &Mutex<Queue>,
    queue_path: &str,
    published: &ArcSwap<PublishedState>,
    config: &Config,
    dry_run_override: Option<bool>,
    remote: Option<SocketAddr>,
    mutation_token: Option<&str>,
) -> Response {
    let remote_str = remote
        .map(|addr| addr.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let Some(auth) = mutation_authorized(
        attested_peer(request, remote),
        request.authorization.as_deref(),
        mutation_token,
    ) else {
        audit_log(format!(
            "freshcrab-api: refused review-decide mutation from {remote_str} (mutation not authorized)"
        ));
        return mutation_refusal(request.authorization.as_deref(), mutation_token);
    };
    if !is_json_content_type(request.content_type.as_deref()) {
        audit_log(format!(
            "freshcrab-api: refused review-decide mutation from {remote_str} (content type is not application/json)"
        ));
        return Response::unsupported_media_type(true);
    }
    let Some((instance, reference, decision, binding_revision)) =
        parse_review_decide_body(&request.body)
    else {
        return Response::bad_request(true);
    };
    let dry_run = DryRun::new(effective_dry_run(dry_run_override, config.dry_run));
    // The record half of the decide snapshot check: a viewed
    // revision the published snapshot already replaced refuses
    // here instead of validating against the older disk row.
    if let Some(revision) = &binding_revision
        && let Some(snapshot) = published.load().snapshot.clone()
        && let Some(record) = snapshot
            .reviews
            .iter()
            .find(|record| record.instance == instance && record.reference == reference)
        && !review_decision_binding_matches(revision, record)
    {
        return Response::stale_decision(true);
    }
    let target_desc = format!(
        "review-decide for {} on {}",
        sanitize_for_log(&reference),
        sanitize_for_log(&instance)
    );
    let act_instance = instance.clone();
    let act_reference = reference.clone();
    let act_decision = decision.clone();
    let result = coordinated_mutation(
        queue,
        queue_path,
        published,
        config,
        &dry_run,
        &target_desc,
        |locked| {
            // A revision-bound review decide resolves against the
            // current record on the queue this attempt holds, like
            // the updater form: the revision must bind the exact
            // escalation the reviewer saw, so a stale page (record
            // gone, no longer escalated, or re-escalated with a
            // changed reason) is a 409 stale decision, never a
            // terminal decision on a new question.
            if let Some(revision) = &binding_revision {
                let binds = locked
                    .find_review(&act_instance, &act_reference)
                    .is_some_and(|record| review_decision_binding_matches(revision, record));
                if !binds {
                    return Err(Response::stale_decision(true));
                }
            }
            // Dry-run records on the shadow fork like the CLI;
            // the namespace gate in `coordinated_mutation`
            // already refused a mismatched store.
            let mut records = ReviewQueue::new(locked);
            match records.record_human_decision(&act_instance, &act_reference, &act_decision) {
                Ok(true) => {
                    records.write_back();
                    Ok((true, true))
                }
                Ok(false) => Err(Response::not_found(true)),
                Err(e) => {
                    audit_detail(format!(
                        "review-decide failed for {} on {}: {}",
                        sanitize_for_log(&act_reference),
                        sanitize_for_log(&act_instance),
                        sanitize_for_log(&e.to_string())
                    ));
                    Err(Response::bad_request(true))
                }
            }
        },
    );
    let (recorded, disk) = match result {
        Ok(done) => done,
        Err(response) => return response,
    };
    if recorded && let Some((before, after)) = &disk {
        overlay_published_record(published, before, after, &instance, &reference);
    }
    audit_log_success(format!(
        "freshcrab-api: review-decide {} on {}: {} ({}) from {remote_str} via {}",
        sanitize_for_log(&reference),
        sanitize_for_log(&instance),
        sanitize_for_log(&decision),
        if dry_run.enabled() {
            "recorded-shadow"
        } else {
            "recorded"
        },
        auth.label()
    ));
    Response::json(&ReviewDecideResponse {
        instance,
        reference,
        decision,
        outcome: if dry_run.enabled() {
            "recorded-shadow".to_string()
        } else {
            "recorded".to_string()
        },
        recorded,
        dry_run: dry_run.enabled(),
        next_cycle_within_secs: config.planner.poll_interval_seconds,
    })
}

/// Parse the prepared-action body: `{"instance", "reference",
/// "action", "prepared_revision", "body"?}` with the action
/// one of approve/edit/dismiss; edit requires a body.
pub(crate) fn parse_prepared_action_body(
    body: &[u8],
) -> Option<(String, String, String, String, Option<String>)> {
    let request: PreparedActionRequest = parse_mutation_body(body)?;
    let PreparedActionRequest {
        instance,
        reference,
        action,
        prepared_revision,
        body,
    } = request;
    let action = required_body_field(action)?;
    if !matches!(action.as_str(), "approve" | "edit" | "dismiss") {
        return None;
    }
    let body = optional_required_body_field(body)?;
    if action == "edit" && body.is_none() {
        return None;
    }
    Some((
        required_body_field(instance)?,
        required_body_field(reference)?,
        action,
        required_body_field(prepared_revision)?,
        body,
    ))
}

/// `POST /api/prepared-action`: approve, edit, or dismiss
/// one prepared review action (audit trust), bound by its
/// opaque revision like the review decide. Approval only
/// records the human click; the next stage run executes
/// through the same arm after revalidating head, binding,
/// authority, and budget. A stale revision is a 409, a
/// missing record a 404. Auth, content type, dry-run
/// namespace, and the coordinated disk path follow the
/// review-decide endpoint.
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_prepared_action(
    request: &HttpRequest,
    queue: &Mutex<Queue>,
    queue_path: &str,
    published: &ArcSwap<PublishedState>,
    config: &Config,
    dry_run_override: Option<bool>,
    remote: Option<SocketAddr>,
    mutation_token: Option<&str>,
) -> Response {
    let remote_str = remote
        .map(|addr| addr.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let Some(auth) = mutation_authorized(
        attested_peer(request, remote),
        request.authorization.as_deref(),
        mutation_token,
    ) else {
        audit_log(format!(
            "freshcrab-api: refused prepared-action mutation from {remote_str} (mutation not authorized)"
        ));
        return mutation_refusal(request.authorization.as_deref(), mutation_token);
    };
    if !is_json_content_type(request.content_type.as_deref()) {
        audit_log(format!(
            "freshcrab-api: refused prepared-action mutation from {remote_str} (content type is not application/json)"
        ));
        return Response::unsupported_media_type(true);
    }
    let Some((instance, reference, action, revision, body)) =
        parse_prepared_action_body(&request.body)
    else {
        return Response::bad_request(true);
    };
    let dry_run = DryRun::new(effective_dry_run(dry_run_override, config.dry_run));
    if let Some(snapshot) = published.load().snapshot.clone()
        && let Some(record) = snapshot
            .reviews
            .iter()
            .find(|record| record.instance == instance && record.reference == reference)
        && !record
            .prepared_action
            .as_ref()
            .is_some_and(|prepared| prepared.revision == revision)
    {
        return Response::stale_decision(true);
    }
    let target_desc = format!(
        "prepared-action {action} for {} on {}",
        sanitize_for_log(&reference),
        sanitize_for_log(&instance)
    );
    let act_instance = instance.clone();
    let act_reference = reference.clone();
    let act_action = action.clone();
    let result = coordinated_mutation(
        queue,
        queue_path,
        published,
        config,
        &dry_run,
        &target_desc,
        |locked| {
            let mut records = ReviewQueue::new(locked);
            let outcome = match act_action.as_str() {
                "approve" => records.approve_prepared(
                    &act_instance,
                    &act_reference,
                    &revision,
                    body.as_deref(),
                ),
                "edit" => records.edit_prepared(
                    &act_instance,
                    &act_reference,
                    &revision,
                    body.as_deref().unwrap_or_default(),
                ),
                _ => records.dismiss_prepared(&act_instance, &act_reference, &revision),
            };
            match outcome {
                Ok(Some(changed)) => {
                    if changed {
                        records.write_back();
                    }
                    Ok((changed, changed))
                }
                Ok(None) => Err(Response::not_found(true)),
                Err(e) => {
                    audit_detail(format!(
                        "prepared-action failed for {} on {}: {}",
                        sanitize_for_log(&act_reference),
                        sanitize_for_log(&act_instance),
                        sanitize_for_log(&e.to_string())
                    ));
                    if e.is_stale_prepared() {
                        Err(Response::stale_decision(true))
                    } else {
                        Err(Response::bad_request(true))
                    }
                }
            }
        },
    );
    let (changed, disk) = match result {
        Ok(done) => done,
        Err(response) => return response,
    };
    if let Some((before, after)) = &disk {
        overlay_published_record(published, before, after, &instance, &reference);
    }
    let outcome = match (action.as_str(), changed, dry_run.enabled()) {
        (_, _, true) => "recorded-shadow",
        ("approve", true, false) => "approved",
        ("approve", false, false) => "already-approved",
        ("edit", true, false) => "edited",
        ("edit", false, false) => "unchanged",
        _ => "dismissed",
    };
    audit_log_success(format!(
        "freshcrab-api: prepared-action {action} {} on {}: {outcome} from {remote_str} via {}",
        sanitize_for_log(&reference),
        sanitize_for_log(&instance),
        auth.label()
    ));
    Response::json(&PreparedActionResponse {
        instance,
        reference,
        action,
        outcome: outcome.to_string(),
        recorded: true,
        dry_run: dry_run.enabled(),
        next_cycle_within_secs: config.planner.poll_interval_seconds,
    })
}

/// One item on the item page: an updater entry, a review
/// record, or an incoming escalation, borrowed from the
/// snapshot. One lookup for every kind — no parallel
/// per-kind item API beside it.
pub enum Item<'a> {
    Updater(&'a QueueEntry),
    Reviewer(&'a ReviewRecord),
    Incoming(&'a crate::review_queue::IncomingEscalation),
}

/// Why an item lookup failed: a malformed query, or a query that
/// names more than one item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemLookupError {
    /// A missing or unknown `kind`, or a missing package/ref.
    BadRequest,
    /// More than one item matches: the query does not identify
    /// one item. A query without `instance` matches any instance,
    /// so a package or reference present in several instances is
    /// ambiguous until the instance is named.
    Ambiguous,
}

pub fn updater_by_identity<'a>(
    snapshot: &'a QueueSnapshot,
    package: &str,
    instance: Option<&str>,
) -> Result<Option<Item<'a>>, ItemLookupError> {
    let mut matches = snapshot.entries.iter().filter(|entry| {
        entry.package == package && instance.is_none_or(|pin| entry.instance == pin)
    });
    let first = matches.next();
    if matches.next().is_some() {
        return Err(ItemLookupError::Ambiguous);
    }
    Ok(first.map(Item::Updater))
}

/// Find the item an `/item` or `/api/item` query names:
/// `kind=updater&package=<package>&instance=<instance>`,
/// `kind=review&ref=<reference>&instance=<instance>`, or
/// `kind=incoming&key=<dedupe key>&instance=<instance>`
/// (`ref` also names an incoming escalation, since several
/// findings share one reference and the key is the precise
/// name). `Ok(None)`
/// is a well-formed query naming nothing (404);
/// `Err(ItemLookupError::BadRequest)` is a missing or unknown
/// `kind`, or a missing package/ref/key (400);
/// `Err(ItemLookupError::Ambiguous)` is a query matching more
/// than one item (400); a duplicated query key is a malformed
/// query (400), never first-wins. The instance rule is one
/// rule for every kind: an absent instance matches any
/// instance, a present one — empty included — pins exactly
/// that instance, so an explicit empty instance names the
/// unstamped row.
pub fn item_from_query<'a>(
    snapshot: &'a QueueSnapshot,
    query: &[(String, String)],
) -> Result<Option<Item<'a>>, ItemLookupError> {
    if has_duplicate_query_keys(query) {
        return Err(ItemLookupError::BadRequest);
    }
    let get = |key: &str| {
        query
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    };
    let kind = get("kind").ok_or(ItemLookupError::BadRequest)?;
    let instance = get("instance");
    match kind {
        "updater" => {
            let package = get("package").ok_or(ItemLookupError::BadRequest)?;
            updater_by_identity(snapshot, package, instance)
        }
        "review" => {
            let reference = get("ref").ok_or(ItemLookupError::BadRequest)?;
            let identity = identity_reference(reference);
            let matches: Vec<&ReviewRecord> = snapshot
                .reviews
                .iter()
                .filter(|record| {
                    // A folding-forge reference spelled in
                    // another case names the stored record;
                    // OBS references stay exact.
                    identity_reference(&record.reference) == identity
                        && instance.is_none_or(|pin| record.instance == pin)
                })
                .collect();
            match matches.as_slice() {
                [] => Ok(None),
                [record] => Ok(Some(Item::Reviewer(record))),
                _ => Err(ItemLookupError::Ambiguous),
            }
        }
        "incoming" => {
            if get("key").is_none() && get("ref").is_none() {
                return Err(ItemLookupError::BadRequest);
            }
            let matches: Vec<_> = snapshot
                .incoming
                .iter()
                .filter(|escalation| {
                    let named = match (get("key"), get("ref")) {
                        (Some(key), _) => escalation.key == key,
                        (None, Some(reference)) => escalation.reference == reference,
                        (None, None) => false,
                    };
                    named && instance.is_none_or(|pin| escalation.instance == pin)
                })
                .collect();
            match matches.as_slice() {
                [] => Ok(None),
                [escalation] => Ok(Some(Item::Incoming(escalation))),
                _ => Err(ItemLookupError::Ambiguous),
            }
        }
        _ => Err(ItemLookupError::BadRequest),
    }
}

/// The four dashboard tabs: the decision home first, then
/// the full queue, activity/budget, and system. The old
/// nine-tab ids stay parseable as legacy aliases (see
/// `LEGACY_DASHBOARD_TABS`) so existing links keep landing
/// on the same section inside its new tab.
pub const DASHBOARD_TABS: &[(&str, &str)] = &[
    ("needs-you", "Needs you"),
    ("queue", "Queue"),
    ("activity", "Activity & budget"),
    ("system", "System"),
];
/// Legacy tab ids from the nine-tab dashboard, accepted in
/// the query string and resolved by the renderer into the
/// four-tab layout: held/escalated/in-progress/parked/
/// orphaned are Queue sections, budget is Activity &
/// budget, cycle/releaser are System sections, and
/// hygiene is a Queue section.
pub const LEGACY_DASHBOARD_TABS: &[&str] = &[
    "budget",
    "cycle",
    "held",
    "escalated",
    "in-progress",
    "parked",
    "orphaned",
    "releaser",
    "hygiene",
];
/// The queue values the dashboard filter offers: the
/// select lists exactly these, so anything else in the query
/// string is ignored (treated as "any") rather than rendering
/// the select with nothing selected.
pub const QUEUE_FILTER_VALUES: &[&str] = &[
    "updater",
    "reviewer",
    "submitter",
    "incoming",
    "hotfix",
    "cleanup",
];
/// The kind values the dashboard filter offers.
pub const KIND_FILTER_VALUES: &[&str] = &["routine", "security", "hotfix"];
/// The activity values the per-day table links use: the
/// select lists exactly these, so anything else in the query
/// string is ignored (treated as "any") rather than rendering
/// the select with nothing selected.
pub const ACTIVITY_VALUES: &[&str] = &[
    "reviewed",
    "req-changes",
    "human",
    "forwards",
    "declined-to-us",
];

/// The dashboard list filters, parsed from the query
/// string: the queue, the state, the forge/instance, the kind,
/// the text search, the needs-a-human preset, and the page.
/// Every filter is optional; an empty value means "any".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListQuery {
    pub tab: Option<&'static str>,
    pub queue: Option<String>,
    pub state: Option<String>,
    pub instance: Option<String>,
    pub kind: Option<String>,
    pub text: Option<String>,
    pub needs_human: bool,
    pub in_progress: bool,
    pub page: usize,
    /// The day filter (`day=YYYY-MM-DD`): only items active on
    /// that UTC day. Parsed once, as the day-start epoch.
    pub day: Option<u64>,
    /// The activity filter (`activity=reviewed|req-changes|human|
    /// forwards|declined-to-us`): only review records
    /// carrying that activity (on `day` when one is set, any day
    /// otherwise). An updater entry carries no review activity,
    /// so an activity filter excludes entries.
    pub activity: Option<String>,
}

impl ListQuery {
    pub fn from_dashboard(query: &[(String, String)]) -> Self {
        Self {
            tab: query
                .iter()
                .find(|(key, _)| key == "tab")
                .and_then(|(_, value)| {
                    DASHBOARD_TABS
                        .iter()
                        .find(|(id, _)| id == value)
                        .map(|&(id, _)| id)
                        .or_else(|| {
                            LEGACY_DASHBOARD_TABS
                                .iter()
                                .find(|id| *id == value)
                                .copied()
                        })
                }),
            in_progress: query
                .iter()
                .any(|(key, value)| key == "progress" && value == "1"),
            ..Self::from_query(query)
        }
    }

    pub fn from_query(query: &[(String, String)]) -> Self {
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
                "day" if !value.is_empty() => {
                    if let Some(day) = parse_day(value) {
                        list.day = Some(day);
                    }
                }
                "activity" if !value.is_empty() && ACTIVITY_VALUES.contains(&value.as_str()) => {
                    list.activity = Some(value.clone())
                }
                "page" => {
                    if let Ok(page) = value.parse::<usize>()
                        && page >= 1
                    {
                        list.page = page;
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
    pub fn to_query_string(&self, page: usize) -> String {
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
        if self.in_progress {
            parts.push("progress=1".to_string());
        }
        if let Some(day) = self.day {
            parts.push(format!("day={}", day_key(day)));
        }
        if let Some(activity) = &self.activity {
            parts.push(format!("activity={}", encode_query_value(activity)));
        }
        parts.push(format!("page={page}"));
        format!("?{}", parts.join("&"))
    }
}

/// One row of the dashboard list: an updater entry or a
/// review record, normalized to the same columns. It feeds the
/// HTML table directly and the `/api/queue` JSON through its
/// DTO conversion, so the two views cannot disagree; the row
/// itself does not serialize. The rendered age is not a field: it is
/// a render-time derivation from `updated_at`, formatted by the
/// HTML loop for visible rows only — building it per row would
/// allocate for rows filtering and pagination then drop, and for
/// JSON, which never carries it.
#[derive(Debug, Clone)]
pub struct QueueRow {
    /// Stable per-row identity for refresh reconciliation:
    /// entries and records by instance plus handle,
    /// incoming findings by their escalation dedupe key —
    /// several findings share one reference (`obs:<id>`),
    /// so the handle alone cannot name a row.
    pub row_id: String,
    /// The handle: a package name for an updater entry, a review
    /// ref for a review record.
    pub handle: String,
    pub entry_index: Option<usize>,
    /// The title: the package for an entry, the record title.
    pub title: String,
    /// The author, for the text search (empty for entries, which
    /// carry no author).
    pub author: String,
    /// The forge/instance the item belongs to.
    pub instance: String,
    /// The queue the item belongs to: updater / reviewer /
    /// submitter / hotfix / cleanup.
    pub queue: &'static str,
    /// True when the row is a review record (false for an updater
    /// entry): the submitter queue holds both, so the item-page
    /// link kind cannot be read off the queue alone.
    pub is_record: bool,
    /// The store state string.
    pub state: String,
    /// The batch-board phase for an updater entry (queued,
    /// updating, gating, reviewing, fixing, ready-to-file,
    /// filed, landed, forwarded, blocked, waiting-user); empty
    /// for a review record, which the board does not cover, and
    /// for skipped work, which is off the board.
    pub phase: String,
    /// True when an in-progress entry's lock is stale (no
    /// progress, or the updater went silent outside the build
    /// step); false for records and for entries that are not
    /// in progress.
    pub stale: bool,
    /// The open human question for an escalated entry, if any.
    pub ask: Option<String>,
    /// The update kind: routine / security / hotfix for entries;
    /// hotfix for a hotfix record, empty for other records
    /// (records carry no update kind).
    pub kind: String,
    /// The effective priority class.
    pub priority: Priority,
    /// True when a config priority override names this handle.
    pub priority_overridden: bool,
    /// The last-update epoch seconds, as stored.
    pub updated_at: String,
    /// True when the record's cooldown expired (the operator must
    /// act); false for entries, which carry no cooldown.
    pub cooldown_expired: bool,
    /// The lock holder, while the item is in progress.
    pub lock_holder: Option<String>,
    /// The lock's step, while the item is in progress.
    pub lock_step: Option<String>,
    /// Seconds of cooldown remaining, while a cooldown is active.
    pub cooldown_remaining_secs: Option<u64>,
    /// Seconds of grace remaining, while a grace is running.
    pub grace_remaining_secs: Option<u64>,
    pub obs_build: Option<Box<builds::Summary>>,
    /// The forge page for an incoming escalation, carried
    /// for the item page's action link (and as the row
    /// link fallback when no dedupe key is present);
    /// `None` for entries and records.
    pub external_url: Option<String>,
}

/// The queue an updater entry belongs to. Precedence is
/// hotfix first (a hotfix entry is hotfix even while its filing
/// is pending), then submitter (a pending filing), then cleanup
/// (a package the hygiene sweep is watching), then updater.
pub fn queue_of_entry(entry: &QueueEntry, hygiene_watched: &HashSet<String>) -> &'static str {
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

/// The queue a review record belongs to. Precedence is
/// hotfix first, then submitter (a forward verdict of DUE — the
/// submitter has something to file), then reviewer. A pending
/// action intent does NOT put a record in the submitter queue:
/// the only production writer of that field is the reviewer
/// follow-up path, so an intent-bearing record is still the
/// reviewer's, not the submitter's.
pub fn queue_of_record(record: &ReviewRecord) -> &'static str {
    if record.hotfix {
        return "hotfix";
    }
    if record
        .forward_verdict
        .as_deref()
        .and_then(ForwardVerdict::parse)
        .is_some_and(|v| v.is_due())
    {
        return "submitter";
    }
    "reviewer"
}

/// The update kind as a word, for the row and the kind filter.
pub fn update_kind_str(kind: UpdateKind) -> &'static str {
    match kind {
        UpdateKind::Routine => "routine",
        UpdateKind::Security => "security",
        UpdateKind::Hotfix => "hotfix",
    }
}

/// The epoch seconds a stored timestamp names, or 0 when it does
/// not parse (a store written by hand): the list sort key — a
/// corrupt value sorts oldest-first, so it surfaces instead of
/// hiding. The day filters do not use this; they exclude a
/// corrupt timestamp (see `updated_day`).
pub(crate) fn updated_at_secs(updated_at: &str) -> u64 {
    updated_at.parse::<u64>().unwrap_or(0)
}

/// The start of the UTC day a stored timestamp falls on, or None
/// when it does not parse (a store written by hand): an
/// unparsable timestamp matches no day filter, not even the
/// epoch day.
pub(crate) fn updated_day(updated_at: &str) -> Option<u64> {
    ts_secs(Some(updated_at)).map(day_start)
}

/// Whether an updater entry passes the list day/activity
/// filters: an entry carries no review activity, so an
/// activity filter excludes it; a day filter keeps it only when
/// its last update falls on that UTC day.
pub(crate) fn list_day_matches_entry(entry: &QueueEntry, query: &ListQuery) -> bool {
    if query.activity.is_some() {
        return false;
    }
    match query.day {
        Some(day) => updated_day(&entry.updated_at) == Some(day),
        None => true,
    }
}

/// Whether an incoming escalation passes the list
/// day/activity filters: it carries no review activity,
/// so an activity filter excludes it like an entry; a day
/// filter keeps it only when it was first seen that UTC
/// day.
pub(crate) fn list_day_matches_incoming(
    escalation: &crate::review_queue::IncomingEscalation,
    query: &ListQuery,
) -> bool {
    if query.activity.is_some() {
        return false;
    }
    match query.day {
        Some(day) => day_start(escalation.first_seen_unix) == day,
        None => true,
    }
}

/// Whether a review record passes the list day/activity filters:
/// an activity filter keeps only records carrying that activity
/// (on `day` when one is set, any day otherwise); a day filter
/// alone keeps records last updated on that UTC day.
pub(crate) fn list_day_matches_record(record: &ReviewRecord, query: &ListQuery) -> bool {
    match (&query.day, &query.activity) {
        (Some(day), Some(activity)) => record_has_activity_on_day(record, activity, *day),
        (Some(day), None) => updated_day(&record.updated_at) == Some(*day),
        (None, Some(activity)) => record_has_activity(record, activity),
        (None, None) => true,
    }
}

/// The seconds remaining until an epoch-seconds deadline, or
/// None when the deadline is absent, unparsable, or past.
pub(crate) fn remaining_secs(until: Option<&str>, now: u64) -> Option<u64> {
    let until = until?.parse::<u64>().ok()?;
    until.checked_sub(now)
}

/// One updater entry as a dashboard row. Staleness reads the
/// current time: the snapshot stamp is when the snapshot
/// was taken, which can lag a cycle behind — a lock that went
/// stale after the take still shows fresh against it. The ask
/// reads only while the entry waits on a human: a handoff record
/// on another status is fix-work routing, not an open question.
pub(crate) fn entry_row(
    entry: &QueueEntry,
    snapshot: &QueueSnapshot,
    overrides: &PreparedPriorityOverrides,
    now: u64,
) -> QueueRow {
    let (priority, overridden) =
        overrides.effective_with_override(&entry.package, entry.kind.default_priority());
    QueueRow {
        row_id: format!("updater:{}:{}", entry.instance, entry.package),
        handle: entry.package.clone(),
        entry_index: None,
        obs_build: None,
        title: entry.package.clone(),
        author: String::new(),
        instance: entry.instance.clone(),
        queue: queue_of_entry(entry, &snapshot.hygiene_watched),
        is_record: false,
        state: entry.status.clone(),
        phase: Queue::board_phase(entry).to_string(),
        stale: Queue::board_stale(entry, now),
        ask: if entry.status == "escalated" {
            entry
                .handoff
                .as_ref()
                .map(|handoff| crate::worker::public_escalation_reason(&handoff.unknown).to_owned())
        } else {
            None
        },
        kind: update_kind_str(entry.kind).to_string(),
        priority,
        priority_overridden: overridden,
        updated_at: entry.updated_at.clone(),
        cooldown_expired: false,
        lock_holder: entry.lock.as_ref().map(|lock| lock.locked_by.clone()),
        lock_step: entry.lock.as_ref().and_then(|lock| lock.step.clone()),
        cooldown_remaining_secs: None,
        grace_remaining_secs: None,
        external_url: None,
    }
}

/// One review record as a dashboard row. A record's default
/// priority is hotfix when flagged hotfix, routine otherwise —
/// records carry no update kind to derive one from.
pub fn record_row(
    record: &ReviewRecord,
    overrides: &PreparedPriorityOverrides,
    now: u64,
) -> QueueRow {
    let default = if record.hotfix {
        Priority::Hotfix
    } else {
        Priority::Routine
    };
    let (priority, overridden) = overrides.effective_with_override(&record.reference, default);
    QueueRow {
        row_id: format!("review:{}:{}", record.instance, record.reference),
        handle: record.reference.clone(),
        entry_index: None,
        obs_build: None,
        title: record.title.clone(),
        author: record.author.clone(),
        instance: record.instance.clone(),
        queue: queue_of_record(record),
        is_record: true,
        state: record.status.clone(),
        // Records have no board phase: the board tracks updater
        // entries, and a review record is not one.
        phase: String::new(),
        stale: false,
        ask: record
            .manual_handling_reason()
            .map(|reason| crate::worker::public_escalation_reason(&reason).to_string()),
        kind: if record.hotfix {
            "hotfix".to_string()
        } else {
            String::new()
        },
        priority,
        priority_overridden: overridden,
        updated_at: record.updated_at.clone(),
        cooldown_expired: record.cooldown_expired(now),
        lock_holder: record.lock.as_ref().map(|lock| lock.locked_by.clone()),
        lock_step: record.lock.as_ref().and_then(|lock| lock.step.clone()),
        // The countdown renders only while the cooldown genuinely
        // applies: self-filed and not hotfix, the same predicate
        // `ReviewQueue::cooldown_active` uses. A hotfix or
        // never-filed row still records a cooldown_until, but the
        // cooldown never held it back, so the cell reads like no
        // cooldown instead of counting down.
        cooldown_remaining_secs: if crate::review_queue::ReviewQueue::cooldown_active(record, now) {
            remaining_secs(record.cooldown_until.as_deref(), now)
        } else {
            None
        },
        grace_remaining_secs: remaining_secs(record.grace_until.as_deref(), now),
        external_url: None,
    }
}

/// One incoming escalation as a dashboard row: the
/// `incoming` queue, state `escalated` (the human is the
/// next actor, so the needs-a-human preset keeps it), the
/// proposed action as the ask, linking its item page by
/// dedupe key like every other row; the forge page rides
/// along as that page's action link.
pub fn incoming_row(
    escalation: &crate::review_queue::IncomingEscalation,
    overrides: &PreparedPriorityOverrides,
) -> QueueRow {
    let (priority, overridden) =
        overrides.effective_with_override(&escalation.reference, Priority::Routine);
    QueueRow {
        row_id: format!("incoming:{}", escalation.key),
        handle: escalation.reference.clone(),
        entry_index: None,
        obs_build: None,
        title: if escalation.title.is_empty() {
            escalation.summary.clone()
        } else {
            escalation.title.clone()
        },
        author: escalation.author.clone(),
        instance: escalation.instance.clone(),
        queue: "incoming",
        is_record: false,
        state: "escalated".to_string(),
        phase: String::new(),
        stale: false,
        ask: Some(format!(
            "{} Proposed: {}",
            escalation.summary, escalation.proposed_action
        )),
        kind: escalation.kind.clone(),
        priority,
        priority_overridden: overridden,
        updated_at: escalation.first_seen_unix.to_string(),
        cooldown_expired: false,
        lock_holder: None,
        lock_step: None,
        cooldown_remaining_secs: None,
        grace_remaining_secs: None,
        external_url: crate::notify::incoming_external_url(
            &escalation.reference,
            &escalation.instance,
            &escalation.instance_url,
            escalation.external_url.as_deref(),
        ),
    }
}

/// The dashboard list: every entry and record as rows,
/// filtered, then sorted by effective priority rank and oldest
/// first (the handle breaks an exact tie, so the order is
/// total). The text search is a case-insensitive substring over
/// the package/reference, the title, and the author. The
/// needs-a-human preset keeps blocked, escalated, and
/// inconclusive items and records whose cooldown expired
/// (parked is the escalated/inconclusive records, so it is
/// subsumed by those states).
pub fn filtered_sorted_rows(
    snapshot: &QueueSnapshot,
    config: &Config,
    query: &ListQuery,
) -> Vec<QueueRow> {
    filtered_sorted_rows_at(snapshot, config, query, now_unix())
}

/// The filtered, sorted rows for one captured `now`: the row
/// builders and the caller share the one instant, so the ages a
/// render derives from `updated_at` and the cooldown/grace the
/// rows carry can never straddle a minute boundary mid-page.
pub fn filtered_sorted_rows_at(
    snapshot: &QueueSnapshot,
    config: &Config,
    query: &ListQuery,
    now: u64,
) -> Vec<QueueRow> {
    let mut rows = dashboard_rows(snapshot, config, query, now);
    apply_status_and_sort(&mut rows, query);
    rows
}

pub fn matches_status(row: &QueueRow, query: &ListQuery) -> bool {
    query.state.as_ref().is_none_or(|state| row.state == *state)
        && (!query.in_progress || row.lock_holder.is_some())
        && (!query.needs_human
            || matches!(row.state.as_str(), "blocked" | "escalated" | "inconclusive")
            || row.cooldown_expired)
}

pub fn dashboard_rows(
    snapshot: &QueueSnapshot,
    config: &Config,
    query: &ListQuery,
    now: u64,
) -> Vec<QueueRow> {
    // Overrides prepared once for every row this render builds.
    let overrides = config.prepare_priority_overrides();
    let mut rows: Vec<QueueRow> = snapshot
        .entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| list_day_matches_entry(entry, query))
        .map(|(index, entry)| QueueRow {
            entry_index: Some(index),
            ..entry_row(entry, snapshot, &overrides, now)
        })
        .chain(
            snapshot
                .reviews
                .iter()
                // Terminal records are archive, not queue:
                // merged/closed/decided work never counts
                // in the queue unless the caller explicitly
                // asks for the terminal state.
                .filter(|record| {
                    record.status != "terminal" || query.state.as_deref() == Some("terminal")
                })
                .filter(|record| list_day_matches_record(record, query))
                .map(|record| record_row(record, &overrides, now)),
        )
        .chain(
            snapshot
                .incoming
                .iter()
                .filter(|escalation| list_day_matches_incoming(escalation, query))
                .map(|escalation| incoming_row(escalation, &overrides)),
        )
        .collect();
    // Lowercase the search needle once, not once per row.
    let needle = query.text.as_ref().map(|text| text.to_lowercase());
    rows.retain(|row| {
        if let Some(queue) = &query.queue
            && row.queue != queue.as_str()
        {
            return false;
        }
        if let Some(instance) = &query.instance
            && row.instance != *instance
        {
            return false;
        }
        if let Some(kind) = &query.kind
            && row.kind != *kind
        {
            return false;
        }
        if let Some(needle) = &needle {
            let haystack = format!("{} {} {}", row.handle, row.title, row.author).to_lowercase();
            if !haystack.contains(needle.as_str()) {
                return false;
            }
        }
        true
    });
    // Dedupe runs after the status filter (in
    // `apply_status_and_sort`), never before it: a
    // filtered view must keep the row that matched the
    // filter, not lose the item to a richer row the
    // filter would have dropped.
    rows
}

/// How directly an incoming kind asks, for dedupe by
/// reference: the richest kind for one SR/PR stands.
/// An incoming SR awaiting an accept/decline decision
/// outranks a comment on it — the decision is the ask,
/// the comment is evidence for it. One table for the
/// queue rows and the Needs-you list.
pub fn incoming_kind_richness(kind: &str) -> u8 {
    match kind {
        "github-changes-requested" | "own-declined" => 90,
        "github-review-requested" | "review-requested" => 80,
        "github-assigned" => 70,
        "incoming" => 65,
        "comment" => 60,
        "github-involved" | "notification" => 50,
        "github-tracking" | "github-org-queue" => 30,
        _ => 45,
    }
}

/// How much a row asks of the human, for dedupe: the
/// richest kind for one reference stands. A
/// changes-requested/own-declined finding outranks an
/// escalated reviewer record, which outranks a review
/// ask, an assignment, an accept/decline decision, a
/// comment, plain involvement, and the unassigned
/// org/tracking notice.
fn row_richness(row: &QueueRow) -> u8 {
    if row.queue == "incoming" {
        return incoming_kind_richness(&row.kind);
    }
    if row.is_record {
        return match row.state.as_str() {
            "escalated" | "inconclusive" => 85,
            "terminal" => 0,
            _ => 20,
        };
    }
    10
}

/// One row per reference: the same SR/PR arriving as a
/// reviewer record and an incoming finding (or as two
/// incoming findings) lists once, under its richest
/// kind. Rows without a forge reference (updater
/// entries) never merge.
pub fn dedupe_rows_by_reference(rows: Vec<QueueRow>) -> Vec<QueueRow> {
    let mut winners: std::collections::HashMap<(String, String), usize> =
        std::collections::HashMap::new();
    for (index, row) in rows.iter().enumerate() {
        if !(row.handle.starts_with("github:") || row.handle.starts_with("obs:")) {
            continue;
        }
        let key = (row.instance.clone(), row.handle.clone());
        let replace = match winners.get(&key) {
            None => true,
            Some(&kept) => row_richness(row) > row_richness(&rows[kept]),
        };
        if replace {
            winners.insert(key, index);
        }
    }
    let keep: std::collections::HashSet<usize> = winners.values().copied().collect();
    rows.into_iter()
        .enumerate()
        .filter(|(index, row)| {
            !(row.handle.starts_with("github:") || row.handle.starts_with("obs:"))
                || keep.contains(index)
        })
        .map(|(_, row)| row)
        .collect()
}

pub fn apply_status_and_sort(rows: &mut Vec<QueueRow>, query: &ListQuery) {
    rows.retain(|row| matches_status(row, query));
    // One row per reference within the filtered set:
    // dedupe after the status filter, so a view keeps
    // the matching row (the locked record under
    // in-progress, the terminal record under
    // state=terminal) instead of losing the item to a
    // richer row outside the filter.
    *rows = dedupe_rows_by_reference(std::mem::take(rows));
    // The key parses `updated_at` once per row, never once
    // per comparison.
    rows.sort_by_cached_key(|row| {
        (
            row.priority.rank(),
            updated_at_secs(&row.updated_at),
            row.handle.clone(),
            row.row_id.clone(),
        )
    });
}

/// One page of rows: 100 rows, the cut disclosed by the
/// caller as "N of M shown". A page past the end renders empty
/// rather than clamping — the navigation offers the way back.
pub fn paginate(rows: Vec<QueueRow>, page: usize) -> (Vec<QueueRow>, usize) {
    let page = page.max(1);
    let total = rows.len();
    let start = (page - 1).saturating_mul(PAGE_SIZE).min(total);
    let end = (start + PAGE_SIZE).min(total);
    (rows[start..end].to_vec(), page)
}

/// Escape the five HTML-significant characters, so a store value
/// can never break out of the markup it renders in.
pub fn escape_html(value: &str) -> String {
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
pub fn duration_text(secs: u64) -> String {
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

pub fn utc_time(timestamp: &str) -> String {
    if timestamp.parse::<u64>().is_err() {
        return escape_html(timestamp);
    }
    let iso = format_cycle_time(timestamp);
    if let Some((date, clock)) = iso.strip_suffix('Z').and_then(|s| s.split_once('T')) {
        return format!(
            "<time datetime=\"{iso}\"><span>{date}</span> <span>{clock} UTC</span></time>"
        );
    }
    escape_html(timestamp)
}

pub fn grouped_tokens(tokens: u64) -> String {
    let mut digits = tokens.to_string();
    let mut index = digits.len();
    while index > 3 {
        index -= 3;
        digits.insert(index, ',');
    }
    digits
}

pub fn age_text(updated_at: &str, now: u64) -> String {
    let Ok(updated) = updated_at.parse::<u64>() else {
        return "Unknown".to_string();
    };
    let diff = now.saturating_sub(updated);
    if diff >= 30 * DAY_SECS {
        day_key(updated)
    } else if diff < 5 {
        "just now".to_string()
    } else {
        format!("{} ago", duration_text(diff))
    }
}

/// The link to one updater entry's item page.
pub fn item_href_updater(entry: &QueueEntry) -> String {
    format!(
        "/item?kind=updater&package={}&instance={}",
        encode_query_value(&entry.package),
        encode_query_value(&entry.instance),
    )
}

/// The link to one review record's item page.
pub fn item_href_reviewer(record: &ReviewRecord) -> String {
    format!(
        "/item?kind=review&ref={}&instance={}",
        encode_query_value(&record.reference),
        encode_query_value(&record.instance),
    )
}

/// The forge link for one item: the submission URL for a
/// review record; for an updater entry the OBS request page when
/// an SR id is recorded. Entries carry no instance URL, so the
/// entry link assumes the default OBS instance.
pub fn forge_link_entry(entry: &QueueEntry) -> Option<String> {
    let sr_id = entry.sr_id.as_deref()?;
    submission_url(&format!("obs:{sr_id}"), "", "")
}

/// The budget panel's data: the money control from the
/// observer snapshot, the review-action caps and the daily SR
/// cap from the queue snapshot and the config, and the
/// last-cycle dispatch from the snapshot. Built once per
/// request and rendered as HTML and JSON from the same values,
/// so the page and the API can never disagree.
pub struct BudgetPanel {
    pub snapshot: BudgetSnapshot,
    pub caps: [ActionCapRow; 4],
    pub total_used: usize,
    pub total_cap: Option<usize>,
    pub total_reached: bool,
    pub srs_filed_today: usize,
    pub daily_sr_cap: Option<u32>,
    /// Whether the daily SR cap is reached: computed once in
    /// `from_snapshots`, so the HTML panel and the JSON API read
    /// the same bool (page/API invariant, no re-computed inline
    /// comparison).
    pub daily_sr_cap_reached: bool,
    pub last_cycle: Option<LastCycleDispatch>,
    pub degraded: Option<String>,
    pub config_warning: Option<String>,
    pub snapshot_at: u64,
    /// The queue snapshot's stamp: the budget half's `snapshot_at`
    /// is the budget take's `at`, so a pair straddling two cycle
    /// generations keeps both stamps instead of one.
    pub queue_snapshot_at: u64,
}

impl BudgetPanel {
    /// Build the panel from one dashboard take, the config, and
    /// the recorded config-load error, if any: the snapshot's
    /// month / today / reservations / pacing, the caps from
    /// `action_cap_rows` against the config's per-kind and total
    /// day caps, the SR count from the snapshot, the last-cycle
    /// dispatch from the snapshot, and the config warning when the
    /// config did not load (the panel then shows the last good
    /// config's caps). Both stamps are kept:
    /// `snapshot_at` is the budget take's stamp,
    /// `queue_snapshot_at` the queue snapshot's.
    pub fn from_snapshots(
        dashboard: &DashboardSnapshot,
        config: &Config,
        config_error: Option<&str>,
    ) -> Self {
        let summary = action_cap_rows(
            &today_action_usage_at(&dashboard.snapshot.reviews, dashboard.budget.at),
            config,
        );
        Self {
            snapshot: dashboard.budget.snapshot.clone(),
            caps: summary.rows,
            total_used: summary.total_used,
            total_cap: summary.total_cap,
            total_reached: summary.total_reached,
            srs_filed_today: dashboard.snapshot.srs_filed_today,
            daily_sr_cap: config.daily_sr_cap,
            daily_sr_cap_reached: dashboard.snapshot.no_sr_slot_left(config.daily_sr_cap),
            last_cycle: dashboard.snapshot.last_cycle_dispatch.clone(),
            degraded: dashboard.budget.degraded.clone(),
            config_warning: StatusData::config_warning_last_good_for(config_error),
            snapshot_at: dashboard.budget.at,
            queue_snapshot_at: dashboard.snapshot.snapshot_at,
        }
    }
}

/// The budget panel as its DTO (`GET /api/budget`): the same
/// values the HTML panel renders, so the API and the page can
/// never disagree. Caps and allowances are `null` when
/// unlimited; the warning is `null` unless the observer is
/// degraded.
pub fn budget_response(panel: &BudgetPanel, query: &[(String, String)]) -> BudgetResponseDto {
    let snapshot = &panel.snapshot;
    let query = spend::Query::api(query);
    let today = query.project(&snapshot.attribution_today);
    let month = query.project(&snapshot.attribution_month);
    let totals = |totals: Vec<crate::observer::PackageTotal<'_>>| {
        totals
            .into_iter()
            .map(|total| {
                let crate::observer::PackageTotal {
                    package,
                    input,
                    output,
                    cache_read,
                    cache_write,
                    cost_micros,
                } = total;
                PackageTotalDto {
                    package: package.to_string(),
                    input,
                    output,
                    cache_read,
                    cache_write,
                    cost_micros,
                }
            })
            .collect()
    };
    BudgetResponseDto {
        snapshot_at: panel.snapshot_at,
        queue_snapshot_at: panel.queue_snapshot_at,
        month: snapshot.month.clone(),
        spent_month: TokensMicrosDto {
            tokens: snapshot.spent_month.0,
            micros: snapshot.spent_month.1,
        },
        month_caps: TokensMicrosCapDto {
            tokens: snapshot.month_caps.0,
            micros: snapshot.month_caps.1,
        },
        spent_today: TokensMicrosDto {
            tokens: snapshot.spent_today.0,
            micros: snapshot.spent_today.1,
        },
        attribution_today: today.wire_rows(),
        attribution_month: month.wire_rows(),
        package_totals: PackageTotalsDto {
            today: totals(today.totals),
            month: totals(month.totals),
        },
        package_coverage: PackageCoverageDto {
            scope: spend::COVERAGE.to_string(),
            unattributed_estimates: AlwaysNull,
            today: today.meta.dto(),
            month: month.meta.dto(),
        },
        daily_allowances: TokensMicrosCapDto {
            tokens: snapshot.daily_allowances.0,
            micros: snapshot.daily_allowances.1,
        },
        pacing: BudgetPacingDto {
            remaining_tokens: snapshot.pacing.0,
            remaining_micros: snapshot.pacing.1,
            days_remaining: snapshot.pacing.2,
        },
        reserved: TokensMicrosDto {
            tokens: snapshot.reserved.0,
            micros: snapshot.reserved.1,
        },
        review_action_caps: panel
            .caps
            .iter()
            .map(|row| {
                // Exhaustive destructure, like the package
                // totals above: a new cap-row field breaks
                // this conversion until the DTO carries it.
                let ActionCapRow {
                    kind,
                    used,
                    day_cap,
                    cap_reached,
                } = row;
                ReviewActionCapDto {
                    kind: kind.to_string(),
                    used: *used,
                    day_cap: *day_cap,
                    cap_reached: *cap_reached,
                }
            })
            .collect(),
        review_action_total: ReviewActionTotalDto {
            used: panel.total_used,
            day_cap: panel.total_cap,
            cap_reached: panel.total_reached,
        },
        daily_sr_cap: DailySrCapDto {
            filed_today: panel.srs_filed_today,
            cap: panel.daily_sr_cap,
            cap_reached: panel.daily_sr_cap_reached,
        },
        last_cycle: panel.last_cycle.clone(),
        warning: panel.degraded.clone(),
        config_warning: panel.config_warning.clone(),
    }
}

/// One dashboard row as its wire DTO. The destructure is
/// exhaustive on purpose: a new `QueueRow` field breaks this
/// conversion until the DTO carries it, so the dashboard and
/// `/api/queue` cannot drift apart silently. `entry_index` is
/// the one deliberate omission — a snapshot position, not
/// wire data.
impl From<QueueRow> for QueueRowDto {
    fn from(row: QueueRow) -> Self {
        let QueueRow {
            row_id,
            handle,
            entry_index: _,
            title,
            author,
            instance,
            queue,
            is_record,
            state,
            phase,
            stale,
            ask,
            kind,
            priority,
            priority_overridden,
            updated_at,
            cooldown_expired,
            lock_holder,
            lock_step,
            cooldown_remaining_secs,
            grace_remaining_secs,
            obs_build,
            external_url,
        } = row;
        QueueRowDto {
            row_id,
            handle,
            title,
            author,
            instance,
            queue: queue.to_string(),
            is_record,
            state,
            phase,
            stale,
            ask,
            kind,
            priority,
            priority_overridden,
            updated_at,
            cooldown_expired,
            lock_holder,
            lock_step,
            cooldown_remaining_secs,
            grace_remaining_secs,
            obs_build: obs_build.map(|summary| (*summary).into()),
            external_url,
        }
    }
}

pub(crate) fn requested_activity(snapshot: &QueueSnapshot, request: &HttpRequest) -> ActivityStats {
    let query = ActivityQuery::from_query(&request.query);
    let now = snapshot.snapshot_at;
    let (from, to) = resolve_activity_range(&query, now);
    activity_stats(snapshot, from, to, now, query.page)
}

/// The longest activity range, in days: terminal records older
/// than this are pruned, so a longer range would silently
/// undercount.
pub(crate) const MAX_ACTIVITY_DAYS: u64 = TERMINAL_RETENTION_DAYS;

/// The default activity range, in days.
pub(crate) const DEFAULT_ACTIVITY_DAYS: u64 = 30;

/// The activity range query: a preset (`range=7|30|90`,
/// days back from today) or a custom range (`from` + `to` as
/// `YYYY-MM-DD`); a lone `from` runs to today, a lone `to` runs
/// from the 90-day cap. Anything malformed falls back to the
/// default, like the list filters: the page always shows the range
/// it actually used, so a bad value is visible, never silent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActivityQuery {
    pub range: Option<u64>,
    pub from: Option<u64>,
    pub to: Option<u64>,
    pub page: cohorts::Page,
}

impl ActivityQuery {
    pub fn from_query(query: &[(String, String)]) -> Self {
        let mut parsed = Self::default();
        for (key, value) in query {
            match key.as_str() {
                "page" => parsed.page.number = value.parse().unwrap_or_default(),
                "sample" => {
                    parsed.page.sample = value
                        .split_once('-')
                        .and_then(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?)))
                }
                "range" => {
                    if let Ok(days) = value.parse::<u64>()
                        && matches!(days, 7 | 30 | 90)
                    {
                        parsed.range = Some(days);
                    }
                }
                "from" if !value.is_empty() => {
                    if let Some(day) = parse_day(value) {
                        parsed.from = Some(day);
                    }
                }
                "to" if !value.is_empty() => {
                    if let Some(day) = parse_day(value) {
                        parsed.to = Some(day);
                    }
                }
                _ => {}
            }
        }
        parsed
    }

    /// The canonical query pairs for this parsed query: one
    /// pair per key, only the values that differ from the
    /// default. Serializing the parsed form is how a caller
    /// holding duplicate keys forwards the effective values
    /// exactly once: the API refuses duplicate keys, and
    /// `from_query`'s rules (a later valid range/from/to
    /// wins, a malformed one keeps the earlier valid value,
    /// a malformed page/sample clears it) decide which
    /// duplicate was effective.
    pub fn to_query_pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(range) = self.range {
            pairs.push(("range", range.to_string()));
        }
        if let Some(from) = self.from {
            pairs.push(("from", day_key(from)));
        }
        if let Some(to) = self.to {
            pairs.push(("to", day_key(to)));
        }
        if self.page.number != 0 {
            pairs.push(("page", self.page.number.to_string()));
        }
        if let Some((runs, filings)) = self.page.sample {
            pairs.push(("sample", format!("{runs}-{filings}")));
        }
        pairs
    }
}

/// Resolve the query to the day range the stats cover, as
/// (from, to) day-start epochs with `to` exclusive: the range is
/// whole UTC days, `to` clamped to the end of today, `from`
/// clamped to `MAX_ACTIVITY_DAYS` back. A preset names the
/// calendar days it covers (a 30-day preset covers 30 days: 29
/// back plus today), so the lookback is `days - 1`. A custom
/// from/to wins over a preset when both are present; a lone
/// `from` runs to today, a lone `to` runs from the cap. A
/// malformed range (from after to) falls back to the default 30
/// days; a well-formed custom range with no overlap with
/// retention returns empty (from, from) instead, so an
/// out-of-retention request shows nothing rather than unrelated
/// recent data.
pub fn resolve_activity_range(query: &ActivityQuery, now: u64) -> (u64, u64) {
    let today = day_start(now);
    let earliest = today.saturating_sub(MAX_ACTIVITY_DAYS * DAY_SECS);
    let preset_range = |days: u64| {
        (
            today.saturating_sub(days.saturating_sub(1) * DAY_SECS),
            today + DAY_SECS,
        )
    };
    let (from, to) = match (query.from, query.to) {
        (Some(from), Some(to)) => (from, to + DAY_SECS),
        (Some(from), None) => (from, today + DAY_SECS),
        (None, Some(to)) => (earliest, to + DAY_SECS),
        _ => preset_range(query.range.unwrap_or(DEFAULT_ACTIVITY_DAYS)),
    };
    let from = from.max(earliest);
    let to = to.min(today + DAY_SECS);
    if from >= to {
        // A custom range the retention window never overlaps is
        // empty, not the default: the caller asked for dates
        // outside retention, and showing the default 30 days
        // would answer a question nobody asked. A malformed
        // range (from after to as given) still falls back to
        // the default, like a preset.
        let malformed = matches!((query.from, query.to), (Some(f), Some(t)) if f > t);
        if !malformed && (query.from.is_some() || query.to.is_some()) {
            (from, from)
        } else {
            preset_range(DEFAULT_ACTIVITY_DAYS)
        }
    } else {
        (from, to)
    }
}

/// The epoch seconds a stored timestamp names, or None when it
/// does not parse (a store written by hand).
pub(crate) fn ts_secs(value: Option<&str>) -> Option<u64> {
    value?.parse::<u64>().ok()
}

/// One decided-outcome event on a record: a posted
/// action, a human decision, or a forward decision. The single
/// source the list filter (`record_has_activity_in`) and the stats
/// aggregator (`activity_stats`) both read, so a leg's membership
/// rule changes once. An event with no parseable timestamp is not
/// an event at all: a bare `human_decision_at` with no decision,
/// or a forward on a record that never self-filed, yields nothing.
pub(crate) enum ActivityEvent<'a> {
    /// A posted action: one event per action.
    PostedAction { ts: u64, action: &'a str },
    /// A human decision: only when a decision is present — a bare
    /// timestamp with no decision is not one.
    HumanDecision { ts: u64, decision: &'a str },
    /// A forward decision on a self-filed record: only when the
    /// record self-filed and carries a verdict.
    ForwardDecision { ts: u64, verdict: &'a str },
}

impl ActivityEvent<'_> {
    pub(crate) fn ts(&self) -> u64 {
        match self {
            ActivityEvent::PostedAction { ts, .. }
            | ActivityEvent::HumanDecision { ts, .. }
            | ActivityEvent::ForwardDecision { ts, .. } => *ts,
        }
    }
}

/// The decided-outcome events on one record, in the order the
/// stats fold them: posted actions, then the human decision, then
/// the forward decision.
pub(crate) fn record_activity_events(record: &ReviewRecord) -> Vec<ActivityEvent<'_>> {
    let mut events = Vec::new();
    for action in &record.action_history {
        if let Ok(ts) = action.at.parse::<u64>() {
            events.push(ActivityEvent::PostedAction {
                ts,
                action: action.action.as_str(),
            });
        }
    }
    if let Some(decision) = &record.human_decision
        && let Some(ts) = ts_secs(record.human_decision_at.as_deref())
    {
        events.push(ActivityEvent::HumanDecision {
            ts,
            decision: decision.as_str(),
        });
    }
    if record.self_filed
        && let Some(verdict) = &record.forward_verdict
        && let Some(ts) = ts_secs(record.forward_decided_at.as_deref())
    {
        events.push(ActivityEvent::ForwardDecision {
            ts,
            verdict: verdict.as_str(),
        });
    }
    events
}

/// Whether a record carries the named activity at any time:
/// the list `activity` filter without a day.
pub(crate) fn record_has_activity(record: &ReviewRecord, activity: &str) -> bool {
    record_has_activity_in(record, activity, u64::MIN, u64::MAX)
}

/// Whether a record carries the named activity on one UTC day:
/// the list `activity` filter with a day.
pub(crate) fn record_has_activity_on_day(record: &ReviewRecord, activity: &str, day: u64) -> bool {
    record_has_activity_in(record, activity, day, day + DAY_SECS)
}

/// Whether a record carries the named activity in [from, to).
/// Activities are the per-day table's columns:
/// `reviewed` is any decided-outcome event (a posted action or
/// a human decision — the decision plus its timestamp, like the
/// stats, never a bare timestamp); `req-changes` a posted
/// request-changes;
/// `human` a human decision (the decision plus its timestamp —
/// a bare timestamp with no decision is not one, like the
/// stats); `forwards` a decided forward on a self-filed record;
/// `declined-to-us` a declined forward on a self-filed record.
/// It reads the shared `record_activity_events` source, like
/// `activity_stats`, so a leg's definition changes once.
pub(crate) fn record_has_activity_in(
    record: &ReviewRecord,
    activity: &str,
    from: u64,
    to: u64,
) -> bool {
    let in_range = |ts: u64| ts_in_range(ts, from, to);
    record_activity_events(record).iter().any(|event| {
        if !in_range(event.ts()) {
            return false;
        }
        match (activity, event) {
            (
                "reviewed",
                ActivityEvent::PostedAction { .. } | ActivityEvent::HumanDecision { .. },
            ) => true,
            ("req-changes", ActivityEvent::PostedAction { action, .. }) => {
                *action == "request-changes"
            }
            ("human", ActivityEvent::HumanDecision { .. }) => true,
            ("forwards", ActivityEvent::ForwardDecision { .. }) => true,
            ("declined-to-us", ActivityEvent::ForwardDecision { verdict, .. }) => {
                ForwardVerdict::parse(verdict).is_some_and(|v| v.is_declined_to_us())
            }
            _ => false,
        }
    })
}

/// A percentage with one decimal, or 0.0 with no denominator
/// (an empty range decides nothing, and 0 of 0 is 0%, never NaN).
pub(crate) fn pct(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        ((part as f64) * 1000.0 / (whole as f64)).round() / 10.0
    }
}

/// A per-day percentage, or None with no denominator (the graph
/// breaks the line there instead of plotting a false 0).
pub fn pct_or_none(part: u64, whole: u64) -> Option<f64> {
    if whole == 0 {
        None
    } else {
        Some(pct(part, whole))
    }
}

/// Apply `f` to the per-day bucket an in-range timestamp falls
/// in; a timestamp outside the table is dropped, never indexed
/// out of bounds — before the range (which `saturating_sub`
/// would otherwise fold onto day 0), past its end, or too large
/// to index (the conversion refuses instead of wrapping to 0).
pub(crate) fn bump_day(
    per_day: &mut [DayActivity],
    from: u64,
    ts: u64,
    f: impl FnOnce(&mut DayActivity),
) {
    if ts < from {
        return;
    }
    let Ok(idx) = usize::try_from((ts - from) / DAY_SECS) else {
        return;
    };
    if let Some(day) = per_day.get_mut(idx) {
        f(day);
    }
}

/// Aggregate the activity stats for [from, to). `now`
/// bounds the cooldown expiry (a cooldown counts as expired only
/// once its time has passed). `from` and `to` are day-start
/// epochs with `to` exclusive, as `resolve_activity_range`
/// returns them.
pub fn activity_stats(
    snapshot: &QueueSnapshot,
    from: u64,
    to: u64,
    now: u64,
    page: cohorts::Page,
) -> ActivityStats {
    let days = to.saturating_sub(from) / DAY_SECS;
    let coverage_start = snapshot
        .outcomes
        .coverage_start
        .map(|start| start.max(cohorts::Outcomes::oldest_start(snapshot.snapshot_at)));
    let mut per_day: Vec<DayActivity> = (0..days)
        .map(|i| DayActivity {
            unknown_run_start: snapshot
                .outcomes
                .unknown_start_days
                .contains(&(from + i * DAY_SECS)),
            cohort_coverage: cohorts::Coverage::for_day(
                from + i * DAY_SECS,
                coverage_start,
                snapshot.snapshot_at,
            ),
            cohorts: Default::default(),
            date: day_key(from + i * DAY_SECS),
            reviewed: 0,
            req_changes: 0,
            human: 0,
            human_declined: 0,
            forwards: 0,
            declined_to_us: 0,
            accepted_pct: None,
            rejected_by_us_pct: None,
            rejected_to_us_pct: None,
        })
        .collect();
    let mut reviewed = 0u64;
    let mut rejected_by_us = 0u64;
    let mut rejected_to_us = 0u64;
    let mut forwards_decided = 0u64;
    let mut reviewed_records = 0u64;
    let mut reviewed_by_tier: BTreeMap<String, u64> = BTreeMap::new();
    let mut reviewed_by_backend: BTreeMap<String, u64> = BTreeMap::new();
    let mut reviewed_self_filed = 0u64;
    let mut actions_by_kind: BTreeMap<String, u64> = BTreeMap::new();
    let mut human_decisions: BTreeMap<String, u64> = BTreeMap::new();
    let mut escalations = 0u64;
    let mut escalations_by_reason: BTreeMap<String, u64> = BTreeMap::new();
    let mut cooldowns_expired = 0u64;
    let mut rejected_by_us_by_reason: BTreeMap<String, u64> = BTreeMap::new();
    let mut forward_verdicts: BTreeMap<String, u64> = BTreeMap::new();
    let in_range = |ts: u64| ts_in_range(ts, from, to);
    for record in &snapshot.reviews {
        let tier = if record.tier.is_empty() {
            "unclassified"
        } else {
            record.tier.as_str()
        };
        let backend = if record.backend.is_empty() {
            "unknown"
        } else {
            record.backend.as_str()
        };
        let mut had_outcome = false;
        // Decided-outcome events: one fold over the shared event
        // source — the same events the list filter reads, so the
        // totals and the list can never disagree about a leg. A
        // forward decision is not a `reviewed` event: it counts
        // toward `forwards_decided` only, like the filter's
        // `reviewed` leg counts posted actions and human decisions
        // only.
        for event in record_activity_events(record) {
            match event {
                ActivityEvent::PostedAction { ts, action } => {
                    if !in_range(ts) {
                        continue;
                    }
                    reviewed += 1;
                    had_outcome = true;
                    *reviewed_by_tier.entry(ocr::scrubbed(tier)).or_insert(0) += 1;
                    *reviewed_by_backend
                        .entry(ocr::scrubbed(backend))
                        .or_insert(0) += 1;
                    if record.self_filed {
                        reviewed_self_filed += 1;
                    }
                    *actions_by_kind.entry(ocr::scrubbed(action)).or_insert(0) += 1;
                    bump_day(&mut per_day, from, ts, |day| day.reviewed += 1);
                    if action == "request-changes" {
                        rejected_by_us += 1;
                        let reason = match &record.matched_rule {
                            Some(rule) => format!("rule \"{rule}\""),
                            None => "no matched rule".to_string(),
                        };
                        *rejected_by_us_by_reason
                            .entry(ocr::scrubbed(&reason))
                            .or_insert(0) += 1;
                        bump_day(&mut per_day, from, ts, |day| day.req_changes += 1);
                    }
                }
                ActivityEvent::HumanDecision { ts, decision } => {
                    if !in_range(ts) {
                        continue;
                    }
                    reviewed += 1;
                    had_outcome = true;
                    *reviewed_by_tier.entry(ocr::scrubbed(tier)).or_insert(0) += 1;
                    *reviewed_by_backend
                        .entry(ocr::scrubbed(backend))
                        .or_insert(0) += 1;
                    if record.self_filed {
                        reviewed_self_filed += 1;
                    }
                    *human_decisions.entry(ocr::scrubbed(decision)).or_insert(0) += 1;
                    bump_day(&mut per_day, from, ts, |day| {
                        day.reviewed += 1;
                        day.human += 1;
                    });
                    if decision == "declined" {
                        rejected_by_us += 1;
                        *rejected_by_us_by_reason
                            .entry("human declined".to_string())
                            .or_insert(0) += 1;
                        bump_day(&mut per_day, from, ts, |day| day.human_declined += 1);
                    }
                }
                ActivityEvent::ForwardDecision { ts, verdict } => {
                    if !in_range(ts) {
                        continue;
                    }
                    forwards_decided += 1;
                    *forward_verdicts.entry(ocr::scrubbed(verdict)).or_insert(0) += 1;
                    bump_day(&mut per_day, from, ts, |day| day.forwards += 1);
                    if ForwardVerdict::parse(verdict).is_some_and(|v| v.is_declined_to_us()) {
                        rejected_to_us += 1;
                        bump_day(&mut per_day, from, ts, |day| day.declined_to_us += 1);
                    }
                }
            }
        }
        // An escalation in range.
        if let Some(ts) = ts_secs(record.escalated_at.as_deref())
            && in_range(ts)
        {
            escalations += 1;
            let reason = record
                .escalation_reason
                .as_deref()
                .map(ocr::scrubbed)
                .unwrap_or_else(|| "no reason".to_string());
            *escalations_by_reason.entry(reason).or_insert(0) += 1;
        }
        // A cooldown expiry in range, once its time has passed —
        // the same expiry `ReviewRecord::cooldown_expired` reads.
        if let Some(until) = record.cooldown_expiry_ts()
            && in_range(until)
            && until <= now
        {
            cooldowns_expired += 1;
        }
        if had_outcome {
            reviewed_records += 1;
        }
    }
    // Batch escalations in range count beside the record and
    // entry legs above, by the batch's own escalated_at.
    for batch in &snapshot.batches {
        if let Some(ts) = ts_secs(batch.escalated_at.as_deref())
            && in_range(ts)
        {
            escalations += 1;
            let reason = batch
                .escalation_reason
                .as_deref()
                .map(ocr::scrubbed)
                .unwrap_or_else(|| "no reason".to_string());
            *escalations_by_reason.entry(reason).or_insert(0) += 1;
        }
    }
    // SRs filed in range: distinct ids, the entry leg (an
    // `sr_id` with a `filed_at` in range) plus the forward leg
    // (a record's durable `self_filed_id`/`self_filed_at`
    // mark) — the same two legs `Queue::srs_filed_on_day`
    // reads, minus the decision-ledger leg, which the snapshot
    // does not carry: a filing whose record mark was dropped by
    // a refresh and whose entry is gone counts through the
    // ledger only, so the display undercounts those. A `gitea:`
    // pull-request handle is not an SR and never counts.
    // Entry escalations in range count too, like the dashboard
    // escalated section (which counts entries and records);
    // batch escalations count in their own leg above.
    // Request ids are per-instance, like the cap count: the
    // same numeric id on two instances is two filings, keyed
    // on (instance_key, id) like the cap.
    let mut filed_ids: std::collections::BTreeSet<(String, String)> =
        std::collections::BTreeSet::new();
    for entry in &snapshot.entries {
        if let Some(id) = &entry.sr_id
            && sr_filed_in_range(id, entry.filed_at.as_deref(), from, to)
        {
            filed_ids.insert((instance_key(&entry.instance).to_string(), id.clone()));
        }
        if let Some(ts) = ts_secs(entry.escalated_at.as_deref())
            && in_range(ts)
        {
            escalations += 1;
            let reason = ocr::reason(entry).unwrap_or("no reason").to_string();
            *escalations_by_reason.entry(reason).or_insert(0) += 1;
        }
    }
    for record in &snapshot.reviews {
        if let (Some(id), Some(at)) = (&record.self_filed_id, &record.self_filed_at)
            && sr_filed_in_range(id, Some(at.as_str()), from, to)
        {
            filed_ids.insert((instance_key(&record.instance).to_string(), id.clone()));
        }
    }
    let srs_filed: u64 = filed_ids.len() as u64;
    for day in &mut per_day {
        if day.unknown_run_start && day.cohort_coverage == cohorts::Coverage::Full {
            day.cohort_coverage = cohorts::Coverage::Partial;
        }
        let rejected = day.req_changes + day.human_declined;
        day.accepted_pct = pct_or_none(day.reviewed - rejected, day.reviewed);
        day.rejected_by_us_pct = pct_or_none(rejected, day.reviewed);
        day.rejected_to_us_pct = pct_or_none(day.declined_to_us, day.forwards);
    }
    ActivityStats {
        cohorts: cohorts::reduce(
            &snapshot.outcomes,
            from,
            to.min(snapshot.snapshot_at.saturating_add(1)),
            &mut per_day,
            page,
            coverage_start,
        ),
        from: day_key(from),
        // An empty range covers no day: its end is its start,
        // not the day before (there is no last covered day).
        to: if days == 0 {
            day_key(from)
        } else {
            day_key(to.saturating_sub(DAY_SECS))
        },
        days,
        reviewed,
        rejected_by_us,
        rejected_by_us_pct: pct(rejected_by_us, reviewed),
        rejected_to_us,
        forwards_decided,
        rejected_to_us_pct: pct(rejected_to_us, forwards_decided),
        reviewed_records,
        reviewed_by_tier,
        reviewed_by_backend,
        reviewed_self_filed,
        actions_by_kind,
        human_decisions,
        escalations,
        escalations_by_reason,
        srs_filed,
        cooldowns_expired,
        rejected_by_us_by_reason,
        forward_verdicts,
        per_day,
    }
}

/// Spawn the daemon API server thread, bound once at startup to
/// `bind:port`, starting from the daemon's already-loaded
/// config and reloading it per request. A bind failure is
/// fatal: the daemon exits 1, since an enabled API is not
/// optional (disable it explicitly with `api_port: 0`). The
/// bind is parsed as an IP literal (config load already
/// rejects non-IP binds; this parse is the defence for any
/// other caller), and a non-loopback bind warns loudly:
/// reads and mutations then require the daemon token.
pub(crate) fn spawn_api_server(
    state: Arc<ApiState>,
    bind: &str,
    port: u16,
    initial: Config,
) -> std::io::Result<JoinHandle<()>> {
    let ip: IpAddr = bind
        .parse()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let addr = SocketAddr::new(ip, port);
    let listener = TcpListener::bind(addr)?;
    if !ip_is_loopback(ip) {
        eprintln!(
            "freshcrab-api: WARNING: listening on {addr}, which is not loopback — reads and mutations require the daemon token (FRESHCRAB_API_TOKEN) from non-loopback peers"
        );
    }
    eprintln!("freshcrab-api: listening on {addr}");
    let handle = thread::Builder::new()
        .name("freshcrab-api".to_string())
        .spawn(move || {
            let result = catch_unwind(AssertUnwindSafe(|| serve(listener, state, initial)));
            if result.is_err() {
                audit_log_background(
                    "freshcrab-api: server thread panicked, listener down (daemon continues)"
                        .to_string(),
                );
            }
        })?;
    Ok(handle)
}

/// Whether an accept failure is worth logging: the first one
/// always, then at most once a second.
pub(crate) fn accept_log_due(last: Option<Instant>) -> bool {
    last.is_none_or(|at| at.elapsed() >= Duration::from_secs(1))
}

/// The accept loop: one connection at a time, each behind
/// socket timeouts and a panic boundary.
pub(crate) fn serve(listener: TcpListener, state: Arc<ApiState>, initial: Config) {
    let mut fallback = FallbackCache::default();
    let mut config = initial;
    let mut last_accept_log: Option<Instant> = None;
    let mut config_cache = ConfigCache::with_boundary_and_state(
        state.mode_boundary.clone(),
        state.broker_state.clone(),
    );
    let mut scan_cache = ScanCache::default();
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(stream) => stream,
            Err(e) => {
                if accept_log_due(last_accept_log) {
                    eprintln!(
                        "freshcrab-api: accept failed ({}), backing off",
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
            handle_connection(
                &mut stream,
                &state,
                &mut fallback,
                &mut config,
                &mut config_cache,
                &mut scan_cache,
            )
        }));
        if result.is_err() {
            audit_log_background("freshcrab-api: handler panic, connection dropped".to_string());
        }
    }
}

/// Only log recognized endpoints, never the raw target from a rejected request.
pub fn audit_scope_request(
    boundary: &str,
    target: Option<&str>,
    remote: Option<SocketAddr>,
    status: u16,
) {
    let Some(path) = target
        .and_then(|s| s.split('?').next())
        .filter(|s| route_class(s).is_some_and(|class| class != RouteClass::Auth))
    else {
        return;
    };
    let peer = remote.map_or_else(|| "unknown".into(), |addr| addr.to_string());
    if status < 400 {
        audit_log_success(format!("{boundary}: {path} from {peer}: {status}"));
    } else {
        audit_log(format!("{boundary}: {path} from {peer}: {status}"));
    }
}

/// One connection: read the request, snapshot the queue, reload
/// the config when the file changed (last good on failure),
/// route, respond. One timer boundary for every parsed request:
/// routing produces the response inside the timer and the
/// socket write happens after it drops — early returns and the
/// normal route alike, so `api_request` never includes
/// `respond`.
pub(crate) fn handle_connection(
    stream: &mut TcpStream,
    state: &ApiState,
    fallback: &mut FallbackCache,
    config: &mut Config,
    config_cache: &mut ConfigCache,
    scan_cache: &mut ScanCache,
) {
    audit_request_reset();
    let deadline = Instant::now() + Duration::from_secs(CONNECTION_TIMEOUT_SECS);
    let peer = stream.peer_addr().ok();
    // HEAD is GET without a body, on parse refusals too:
    // read the bounded method prefix before parsing, route
    // the parsed request as GET, and strip the body at the
    // one respond() below.
    let prefix = read_method_prefix(stream, deadline);
    let mut head_only = prefix.head_only;
    let audit_path: Option<String>;
    let response = match read_request_at(
        &mut prefix.chain(stream, deadline),
        deadline,
        RequestBoundary::Daemon,
        peer,
        &[],
    ) {
        Ok((mut request, scope_protocol)) if scope::handles(&request.path) => {
            head_only = request.method == "HEAD";
            if head_only {
                request.method = "GET".to_string();
            }
            let _request_timer = state.metrics.timer_quiet(crate::metrics::STAGE_API_REQUEST);
            let remote = peer;
            // Scope routes read the config file themselves:
            // clamp a copy and publish any safe flip first,
            // so a running broker does not authorize against
            // the previous gate during scope I/O. The served
            // config and cache stay untouched: a rejected
            // apply must not force a reload.
            let snapshot_generation = state.mode_boundary.releaser_switch_generation();
            if let Ok(mut on_disk) = load_config(&state.config_path) {
                state
                    .mode_boundary
                    .clamp_reload(snapshot_generation, &mut on_disk);
            }
            state.mode_boundary.publish_restriction(&state.broker_state);
            let mut replaced = false;
            let response = scope::handle(
                &request,
                &state.config_path,
                &state.queue,
                &state.queue_path,
                &state.published,
                remote,
                &mut replaced,
                scope_protocol,
                state.mutation_token.as_deref(),
            );
            audit_path = Some(request.path.clone());
            // scope::handle audits POST outcomes itself
            // while the request slot is armed; no second
            // success line here.
            if replaced {
                // The cache resets so the replaced file
                // reloads; the shared boundary and broker
                // state survive the reset.
                config_cache.reset_for_scope_apply();
                config_cache.reload_if_stale(&state.config_path, config);
            }
            Some(response)
        }
        Ok((mut request, _)) => {
            head_only = request.method == "HEAD";
            if head_only {
                request.method = "GET".to_string();
            }
            // Per-request stage timing: parsed request to routed
            // response, recorded quietly — the aggregates on the
            // cycle tab carry it, not a log line per request.
            audit_path = Some(request.path.clone());
            let _request_timer = state.metrics.timer_quiet(crate::metrics::STAGE_API_REQUEST);
            route_connection(
                stream,
                state,
                fallback,
                config,
                config_cache,
                scan_cache,
                &request,
            )
        }

        Err(ParseError::Forbidden(_, message, target)) => {
            audit_path = target
                .as_deref()
                .map(|t| t.split('?').next().unwrap_or_default().to_string());
            Some(refused_request(
                stream,
                target.as_deref(),
                Response::forbidden_message(true, message),
            ))
        }
        Err(ParseError::Oversized(target)) => {
            audit_path = target
                .as_deref()
                .map(|t| t.split('?').next().unwrap_or_default().to_string());
            Some(refused_request(
                stream,
                target.as_deref(),
                Response::payload_too_large(true),
            ))
        }
        Err(ParseError::Malformed(target) | ParseError::Incomplete(target)) => {
            audit_path = target
                .as_deref()
                .map(|t| t.split('?').next().unwrap_or_default().to_string());
            Some(refused_request(
                stream,
                target.as_deref(),
                Response::bad_request(true),
            ))
        }
    };
    if let Some(response) = response {
        // Every daemon refusal routes through the bounded
        // audit log at this construction layer, recognized
        // routes only, never the raw target; deferred
        // handler detail rides this peer/status line.
        let path = audit_path
            .as_deref()
            .filter(|path| route_class(path).is_some())
            .unwrap_or("<unrecognized>");
        audit_final_outcome(
            format!(
                "freshcrab-api: {path} from {}: {}",
                peer.map_or_else(|| "unknown".to_string(), |addr| addr.to_string()),
                response.status
            ),
            response.status,
        );
        respond(stream, &response, head_only);
        if audit_path.as_deref() != Some("/api/item/log") || response.status >= 400 {
            drain_after_response(stream);
        }
        audit_request_end();
    }
}
