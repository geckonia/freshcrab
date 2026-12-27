//! HTTP client abstraction.
//!
//! All network access goes through the [`HttpClient`] trait so the unit
//! tests can inject a fake that returns canned responses instead of
//! hitting the live network. The real implementation uses ureq (a small
//! synchronous HTTP client). Every request identifies itself with a
//! User-Agent that links to the project repository, as Repology requires
//! for bulk clients.

use std::collections::HashMap;
#[cfg(any(test, feature = "test-support"))]
use std::collections::HashSet;
use std::fmt;
use std::io::Read;
use std::sync::Mutex;
use ureq::ResponseExt;
use ureq::http::HeaderMap;

pub const USER_AGENT: &str = concat!(
    "freshcrab/",
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("CARGO_PKG_REPOSITORY"),
    ")"
);

/// Error from an HTTP request.
///
/// A 401 on a credentialed call (bad or rotated credentials) is
/// an auth rejection and a 403 is a forbidden, each a distinct
/// variant: the caller can tell an auth rejection apart from a 500
/// or a transport failure, so credential rotation fails the run
/// loudly instead of yielding per-package skips, while a denied
/// endpoint stays scoped. A 401 on an unauthenticated read is
/// [`HttpError::Other`] — a proxy 401 on a public read leaves
/// the run going — while a 403 is [`HttpError::Forbidden`]
/// credentialed or not: the status is the fact, and a caller
/// facing a client-name block (Repology) must tell it from a
/// 500 without parsing error text. What a Forbidden stops is
/// the caller's decision: a credentialed denial escaping a
/// poll is loud, a public read's 403 stays local to its
/// source. A 404 is a distinct variant too
/// ([`HttpError::NotFound`]): the status, not the error text, decides
/// it, so a mapping matches a missing resource only by its status.
/// A 429 is a distinct variant as well ([`HttpError::RateLimited`]):
/// rate-limit detection keys on the variant, never on the error
/// text, so a reworded message cannot silently break it. A timeout
/// is a distinct variant as well ([`HttpError::Timeout`]): a timeout
/// is transient and worth retrying, so the retry decision keys on
/// the variant, never on the error text. A socket read timeout
/// surfaces as a timed-out or would-block io kind and reads
/// [`HttpError::Timeout`] either way. A transport failure
/// before an answer arrived (DNS, routing, refused/reset/
/// aborted, broken pipe, truncated stream, interrupted
/// socket) is [`HttpError::Transient`], classified
/// at the mapper from the typed ureq variant / io `ErrorKind`
/// — never from error-text phrases, which miss spellings.
/// Any other failure is [`HttpError::Other`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    /// The server rejected the credentials (HTTP 401: bad or
    /// expired token). Carries the underlying error text (e.g.
    /// `http status: 401`). A 403 is not this: a 403 means the
    /// credentials are fine but the request is not allowed, so it
    /// reads `Forbidden` — the two must never collapse, because a
    /// dead token is a global failure while a denied endpoint is
    /// scoped to one repository.
    AuthRejected(String),
    /// The server refused the request (HTTP 403: the credentials
    /// are valid but the token may not do this here). Carries the
    /// underlying error text (e.g. `http status: 403`). A caller
    /// that needs the distinction — a credential rejection stops
    /// everything, a permission denial silences one endpoint on
    /// one repository — reads this variant, not the error text.
    Forbidden(String),
    /// The server rejected the request (HTTP 400). Carries the
    /// underlying error text (e.g. `http status: 400`). A caller
    /// that needs the distinction — a JQL the server refuses, a
    /// body the server will not accept — reads this variant, not
    /// the error text: a 400 is a caller error, never a transport
    /// failure or an auth rejection.
    BadRequest(String),
    /// The server answered 404 (the resource does not exist). Carries
    /// the underlying error text (e.g. `http status: 404`).
    NotFound(String),
    /// The server rate-limited the call (HTTP 429). Carries the
    /// underlying error text (e.g. `http status: 429`).
    RateLimited(String),
    /// The call timed out. Carries the underlying error text.
    /// A socket read timeout surfaces as a timed-out or
    /// would-block io kind; both read this variant. A caller
    /// that needs the distinction — a timeout is transient
    /// and worth retrying, unlike a bad request — reads this
    /// variant, not the error text.
    Timeout(String),
    /// A transport failure before an answer arrived: DNS or
    /// routing failure, refused/reset/aborted connection,
    /// broken pipe, truncated stream, interrupted socket.
    /// Classified typed at the mapper (ureq variant /
    /// io `ErrorKind`); worth one retry, like a timeout.
    /// Carries the underlying error text.
    Transient(String),
    /// The response body exceeded the caller's byte cap
    /// (a bounded read): deterministic at that cap, never a
    /// truncated body. A caller that must tell an oversized
    /// document from a transient fetch failure reads this
    /// variant, not the error text.
    BodyTooLarge(String),
    /// Any other HTTP or transport failure (other statuses,
    /// unreadable bodies). Carries the underlying error text.
    Other(String),
}

impl HttpError {
    /// True when the server rejected the credentials (401).
    pub fn is_auth_rejected(&self) -> bool {
        matches!(self, HttpError::AuthRejected(_))
    }

    /// True when the server refused the request (403).
    pub fn is_forbidden(&self) -> bool {
        matches!(self, HttpError::Forbidden(_))
    }

    /// True when the server rejected the request (HTTP 400).
    pub fn is_bad_request(&self) -> bool {
        matches!(self, HttpError::BadRequest(_))
    }

    /// True when the server answered 404 (the resource does not exist).
    pub fn is_not_found(&self) -> bool {
        matches!(self, HttpError::NotFound(_))
    }

    /// True when the server rate-limited the call (429).
    pub fn is_rate_limited(&self) -> bool {
        matches!(self, HttpError::RateLimited(_))
    }

    /// True when the call timed out.
    pub fn is_timeout(&self) -> bool {
        matches!(self, HttpError::Timeout(_))
    }

    /// True for a transport failure worth one retry: a
    /// timeout, or a disconnect/reset before an answer
    /// arrived. Status answers (403/404/429/5xx) are
    /// answers, never retried — retrying a throttle only
    /// deepens it. The classification happened typed at
    /// the mapper; this reads the variant only.
    /// True when the body exceeded the caller's byte cap.
    pub fn is_body_too_large(&self) -> bool {
        matches!(self, HttpError::BodyTooLarge(_))
    }

    pub fn is_transient_transport(&self) -> bool {
        matches!(self, HttpError::Timeout(_) | HttpError::Transient(_))
    }
}

/// Run `read`, retrying once after `delay` when it fails
/// transiently (see [`HttpError::is_transient_transport`]):
/// a disconnect is noise, not an answer, and losing a
/// source on it flips sweep coverage run to run on which
/// packages happened to disconnect. A second failure
/// stands.
pub fn retry_transient_once<T>(
    delay: std::time::Duration,
    mut read: impl FnMut() -> Result<T, HttpError>,
) -> Result<T, HttpError> {
    match read() {
        Err(error) if error.is_transient_transport() => {
            std::thread::sleep(delay);
            read()
        }
        result => result,
    }
}

/// The collector transient-retry pause.
pub const TRANSIENT_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(2);

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpError::AuthRejected(msg) => write!(f, "http error (auth rejected): {msg}"),
            HttpError::Forbidden(msg) => write!(f, "http error (forbidden): {msg}"),
            HttpError::BadRequest(msg) => write!(f, "http error (bad request): {msg}"),
            HttpError::NotFound(msg) => write!(f, "http error (not found): {msg}"),
            HttpError::RateLimited(msg) => write!(f, "http error (rate limited): {msg}"),
            HttpError::Timeout(msg) => write!(f, "http error (timed out): {msg}"),
            HttpError::Transient(msg) => write!(f, "http error (transient): {msg}"),
            HttpError::BodyTooLarge(msg) => write!(f, "http error (body too large): {msg}"),
            HttpError::Other(msg) => write!(f, "http error: {msg}"),
        }
    }
}

impl std::error::Error for HttpError {}

/// Total body size for a streamed download, from `Content-Range`
/// (`bytes a-b/total`) when the server answered a range, else from
/// `Content-Length` on a full response. None when neither header
/// parses: on a range without `Content-Range`, `Content-Length` is
/// the remaining length, not the total, so it must not be reported
/// as one — the downloader treats the size as unknown instead.
fn total_size(headers: &HeaderMap, ranged: bool) -> Option<u64> {
    if ranged {
        return headers
            .get("content-range")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.rsplit('/').next())
            .and_then(|total| total.trim().parse::<u64>().ok());
    }
    headers
        .get("content-length")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
}

/// The served identity of a streamed download. A validator
/// (`ETag`, else `Last-Modified`) names the content: the same
/// validator under a new clock generation is still the previous
/// generation's dump. The final URI after redirects only names
/// the location: a changed URI proves a changed dump (the
/// `latest` file redirects to a dated file), but the same URI
/// proves nothing — new content can be served from it — so a
/// URI identity never holds a generation back. The dump
/// downloader records this with its partial file and restarts
/// from zero when it changes, instead of splicing two
/// different dumps together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamIdentity {
    Validator(String),
    Uri(String),
}

impl StreamIdentity {
    pub fn validator(value: impl Into<String>) -> Self {
        StreamIdentity::Validator(value.into())
    }

    pub fn uri(value: impl Into<String>) -> Self {
        StreamIdentity::Uri(value.into())
    }

    /// True when equality with a recorded identity proves the
    /// content is unchanged: a validator does, a URI does not.
    pub fn proves_unchanged(&self) -> bool {
        matches!(self, StreamIdentity::Validator(_))
    }
}

/// The stored shape of a [`StreamIdentity`]: a tagged object.
/// A plain string is the shape written before the kind was
/// recorded; it reads as a validator, which is safe either
/// way — a legacy URI then differs in kind from the URI the
/// server states now, so it promotes instead of holding the
/// generation, and a legacy validator still matches.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
enum StreamIdentityRepr {
    Legacy(String),
    Tagged {
        kind: StreamIdentityKind,
        value: String,
    },
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
enum StreamIdentityKind {
    Validator,
    Uri,
}

impl serde::Serialize for StreamIdentity {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let (kind, value) = match self {
            StreamIdentity::Validator(value) => (StreamIdentityKind::Validator, value),
            StreamIdentity::Uri(value) => (StreamIdentityKind::Uri, value),
        };
        StreamIdentityRepr::Tagged {
            kind,
            value: value.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for StreamIdentity {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(match StreamIdentityRepr::deserialize(deserializer)? {
            StreamIdentityRepr::Legacy(value) => StreamIdentity::Validator(value),
            StreamIdentityRepr::Tagged {
                kind: StreamIdentityKind::Validator,
                value,
            } => StreamIdentity::Validator(value),
            StreamIdentityRepr::Tagged {
                kind: StreamIdentityKind::Uri,
                value,
            } => StreamIdentity::Uri(value),
        })
    }
}

fn stream_identity(
    response: &ureq::http::Response<ureq::Body>,
    url: &str,
) -> Option<StreamIdentity> {
    let headers = response.headers();
    headers
        .get("etag")
        .and_then(|value| value.to_str().ok())
        .map(StreamIdentity::validator)
        .or_else(|| {
            headers
                .get("last-modified")
                .and_then(|value| value.to_str().ok())
                .map(StreamIdentity::validator)
        })
        .or_else(|| {
            let uri = response.get_uri().to_string();
            if uri != url {
                Some(StreamIdentity::uri(uri))
            } else {
                None
            }
        })
}

/// True when an io error kind is a transport failure worth
/// one retry: the socket/DNS/routing kinds that mean no
/// answer arrived. `TimedOut`/`WouldBlock` read as a timeout
/// at the mapper (a socket read timeout surfaces as either),
/// so they are not listed here.
fn io_kind_is_transient(kind: std::io::ErrorKind) -> bool {
    use std::io::ErrorKind;
    matches!(
        kind,
        ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::NotConnected
            | ErrorKind::BrokenPipe
            | ErrorKind::Interrupted
            | ErrorKind::UnexpectedEof
            | ErrorKind::AddrNotAvailable
            | ErrorKind::NetworkDown
            | ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
    )
}

/// Classify a ureq error typed: `Some` when the variant
/// itself decides the [`HttpError`] — a status (401 only on
/// a credentialed call), a timeout, or a transient transport
/// failure (DNS, connection failure, proxy connect failure,
/// a stalled body, or an io kind above, including one inside
/// a decompression failure). `None` for everything else,
/// which the caller maps to `Other` with its own text
/// handling (the webhook mapper scrubs its secret URL).
/// One classification for every mapper, so no path can drift
/// into text-phrase matching.
fn classify_ureq_error(e: &ureq::Error, credentialed: bool) -> Option<HttpError> {
    let text = e.to_string();
    Some(match e {
        ureq::Error::StatusCode(400) => HttpError::BadRequest(text),
        ureq::Error::StatusCode(401) if credentialed => HttpError::AuthRejected(text),
        ureq::Error::StatusCode(403) => HttpError::Forbidden(text),
        ureq::Error::StatusCode(404) => HttpError::NotFound(text),
        ureq::Error::StatusCode(429) => HttpError::RateLimited(text),
        // BadUri's display embeds the whole URL, which can
        // carry a credential: fixed message, never the URL.
        ureq::Error::BadUri(_) => HttpError::Other("bad uri".to_string()),
        ureq::Error::Timeout(_) => HttpError::Timeout(text),
        ureq::Error::BodyExceedsLimit(_) => HttpError::BodyTooLarge(text),
        ureq::Error::HostNotFound
        | ureq::Error::ConnectionFailed
        | ureq::Error::ConnectProxyFailed(_)
        | ureq::Error::BodyStalled => HttpError::Transient(text),
        // One io-kind classification for both wrappers: a
        // gzip body whose socket read times out surfaces as
        // Decompress(TimedOut), and must retry like the
        // bare Io(TimedOut) it is.
        ureq::Error::Io(io) | ureq::Error::Decompress(_, io)
            if matches!(
                io.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ) =>
        {
            HttpError::Timeout(text)
        }
        ureq::Error::Io(io) | ureq::Error::Decompress(_, io) if io_kind_is_transient(io.kind()) => {
            HttpError::Transient(text)
        }
        _ => return None,
    })
}

/// Map a ureq error to [`HttpError`] for an unauthenticated read:
/// a 401 is a plain failure, a 403 is a forbidden, a 429 is a
/// rate limit, a timeout/transient transport failure is its
/// own variant: the status — or the error kind — decides it
/// here, so a caller that keys on the variant never reads
/// the error text. This is the transport-error fallback only:
/// the unauthenticated call sites read error responses
/// themselves (see `map_error_response`), because a 403 that
/// carries a rate-limit signal is a rate limit, never a
/// forbidden — GitHub answers an exhausted unauthenticated
/// quota that way, and the signal lives in the response.
fn map_ureq_error(e: ureq::Error) -> HttpError {
    classify_ureq_error(&e, false).unwrap_or_else(|| HttpError::Other(e.to_string()))
}

/// Scrub a webhook URL out of an error message: the URL carries
/// its secret in the path, so a message that embeds it would print
/// the credential into the logs. An empty URL has nothing to scrub
/// — `str::replace` on an empty pattern would corrupt the message
/// (it inserts the replacement between every character).
pub(crate) fn scrub_webhook_url(url: &str, msg: &str) -> String {
    if url.is_empty() {
        msg.to_string()
    } else {
        msg.replace(url, "[webhook url]")
    }
}

/// Map a ureq error from a webhook send to [`HttpError`]: a
/// webhook URL carries its secret in the path, and ureq's
/// `BadUri` display is `bad uri: {url}` — the whole URL — so a
/// misconfigured value would print the credential into the logs
/// the send-failure message goes to. `BadUri` is matched directly
/// with a fixed message, never carrying the URL (a `replace` would
/// miss a normalized or encoded spelling of it); every other error
/// has the configured URL scrubbed out of its text. The mapped
/// message never carries the URL; the channel (named by the caller)
/// is the only identifier a send failure gets. Classification is
/// the shared typed one (403 forbidden, 429 rate limit, timeout
/// and transient transport their own variants), scrubbed.
fn map_ureq_webhook_error(url: &str, e: ureq::Error) -> HttpError {
    if matches!(e, ureq::Error::BadUri(_)) {
        return HttpError::Other("bad webhook uri".to_string());
    }
    let scrub = |msg: String| scrub_webhook_url(url, &msg);
    match classify_ureq_error(&e, false) {
        Some(HttpError::BadRequest(msg)) => HttpError::BadRequest(scrub(msg)),
        Some(HttpError::Forbidden(msg)) => HttpError::Forbidden(scrub(msg)),
        Some(HttpError::NotFound(msg)) => HttpError::NotFound(scrub(msg)),
        Some(HttpError::RateLimited(msg)) => HttpError::RateLimited(scrub(msg)),
        Some(HttpError::Timeout(msg)) => HttpError::Timeout(scrub(msg)),
        Some(HttpError::Transient(msg)) => HttpError::Transient(scrub(msg)),
        _ => HttpError::Other(scrub(e.to_string())),
    }
}

/// Map a ureq error to [`HttpError`] for a credentialed call
/// (`get_auth`, `get_bearer`, `post` with credentials): 401 is an
/// auth rejection, 403 is a forbidden, 429 is a rate limit,
/// timeout/transient transport their own variants, everything
/// else is a plain failure. This is the transport-error
/// fallback only: the credentialed call sites read error responses
/// themselves (see `map_error_response`), because a
/// 403 that carries a rate-limit signal is a rate limit, never a
/// forbidden — and that signal lives in the response, which a bare
/// `Error::StatusCode` does not carry. The status arms below are a
/// defensive fallback for a caller that maps a bare status.
fn map_ureq_auth_error(e: ureq::Error) -> HttpError {
    classify_ureq_error(&e, true).unwrap_or_else(|| HttpError::Other(e.to_string()))
}

/// Map a ureq error from reading a response body to [`HttpError`]:
/// the same typed classification as the request phase — a
/// timeout after the headers is a timeout, a reset/truncated
/// body is transient, a status is its status variant — so
/// the retry decision keys on the variant wherever the
/// failure surfaced.
fn map_body_read_error(e: ureq::Error) -> HttpError {
    classify_ureq_error(&e, false).unwrap_or_else(|| HttpError::Other(e.to_string()))
}

/// How much of an error body the rate-limit check reads: a
/// GitHub error body is a short JSON message, but the message
/// must not be missed only because padding ahead of it — or a
/// tail cut by the cap — pushed it past a small bound, so the
/// cap is generous; an unbounded read would still let a hostile
/// error page stall the poll.
const RATE_LIMIT_BODY_CAP: u64 = 65536;

/// The error's own `message` from a JSON error body, which may
/// be cut short by the read cap: the strict parse first, so a
/// well-formed body reads exactly its top-level message; on a
/// truncated body the parse fails, and the message value is read
/// straight out of the prefix instead — a string cut short by
/// the cap still counts when what arrived already names the
/// limit. Only the value of a top-level "message" key is
/// ever read, never a nested message or incidental text
/// elsewhere in the body.
fn error_body_message(body: &str) -> Option<String> {
    match serde_json::from_str::<serde_json::Value>(body) {
        // A well-formed body reads exactly its top-level
        // message: a body that parses but carries no top-level
        // string message has no message to recover, so a nested
        // message never stands in for the error's own message.
        Ok(value) => value.get("message")?.as_str().map(str::to_string),
        // A body the cap cut is not well-formed JSON: recover
        // the top-level message out of the prefix instead.
        Err(_) => error_message_from_prefix(body),
    }
}

/// Read a JSON string starting at the opening quote at
/// `chars[start]`: the content with JSON escapes decoded, the
/// index just past the closing quote, and whether the string
/// terminated. A cut string runs to the end of the input,
/// unterminated, with the partial content. A `\uXXXX` escape
/// decodes to the character it names — including a surrogate
/// pair, which decodes to the one character — so an escaped
/// space inside the rate-limit phrase still reads as the
/// phrase; a lone surrogate decodes to the replacement
/// character. An escape the cap cut short stays literal: the
/// partial content is the message as far as it arrived, and a
/// cut escape never invents the character it names.
fn read_prefix_string(chars: &[char], start: usize) -> (String, usize, bool) {
    let mut message = String::new();
    let mut i = start + 1;
    while i < chars.len() {
        match chars[i] {
            '\\' => {
                let Some(escaped) = chars.get(i + 1) else {
                    return (message, chars.len(), false);
                };
                match escaped {
                    'u' => match read_unicode_escape(chars, i + 2) {
                        Some((decoded, next)) => {
                            message.push(decoded);
                            i = next;
                        }
                        None => {
                            // The cap cut the escape short, or
                            // it is not hex: keep what arrived
                            // literally and keep scanning — a
                            // partial escape never invents the
                            // character it names.
                            message.push('\\');
                            message.push('u');
                            i += 2;
                        }
                    },
                    '"' => {
                        message.push('"');
                        i += 2;
                    }
                    '\\' => {
                        message.push('\\');
                        i += 2;
                    }
                    '/' => {
                        message.push('/');
                        i += 2;
                    }
                    'b' => {
                        message.push('\u{8}');
                        i += 2;
                    }
                    'f' => {
                        message.push('\u{c}');
                        i += 2;
                    }
                    'n' => {
                        message.push('\n');
                        i += 2;
                    }
                    'r' => {
                        message.push('\r');
                        i += 2;
                    }
                    't' => {
                        message.push('\t');
                        i += 2;
                    }
                    _ => {
                        message.push(*escaped);
                        i += 2;
                    }
                }
            }
            '"' => return (message, i + 1, true),
            other => {
                message.push(other);
                i += 1;
            }
        }
    }
    (message, chars.len(), false)
}

/// Decode the `\uXXXX` escape whose first hex digit is at
/// `chars[start]`: the character and the index just past the
/// escape. A high surrogate followed by a `\uXXXX` low
/// surrogate decodes to the one combined character; a lone
/// surrogate decodes to the replacement character. `None` when
/// fewer than four hex digits follow or one is not hex — the
/// escape is cut short or malformed, so the caller keeps it
/// literal instead of inventing the character.
fn read_unicode_escape(chars: &[char], start: usize) -> Option<(char, usize)> {
    let digit = |at: usize| chars.get(at).and_then(|c| c.to_digit(16));
    let unit = (digit(start)? << 12)
        | (digit(start + 1)? << 8)
        | (digit(start + 2)? << 4)
        | digit(start + 3)?;
    if (0xD800..0xDC00).contains(&unit)
        && chars.get(start + 4) == Some(&'\\')
        && chars.get(start + 5) == Some(&'u')
    {
        let low = (digit(start + 6)? << 12)
            | (digit(start + 7)? << 8)
            | (digit(start + 8)? << 4)
            | digit(start + 9)?;
        if (0xDC00..0xE000).contains(&low) {
            let combined = 0x1_0000 + ((unit - 0xD800) << 10) + (low - 0xDC00);
            return Some((char::from_u32(combined).unwrap_or('\u{FFFD}'), start + 10));
        }
        return Some(('\u{FFFD}', start + 4));
    }
    if (0xD800..0xE000).contains(&unit) {
        return Some(('\u{FFFD}', start + 4));
    }
    Some((char::from_u32(unit).unwrap_or('\u{FFFD}'), start + 4))
}

/// The `message` string value out of a JSON prefix whose tail
/// was cut: only a top-level `message` — a direct member of the
/// outermost object — is ever read, so a nested message cannot
/// stand in for the error's own message. The scan tracks
/// object/array depth outside strings, honouring backslash
/// escapes so an escaped quote cannot end a string early and a
/// brace inside a string cannot move the depth. A missing
/// closing quote means the cap cut the string: the partial
/// content is the message as far as it arrived. Duplicate
/// top-level keys keep the last value, like the strict parse,
/// and a last duplicate whose value is not a string clears
/// any earlier one.
fn error_message_from_prefix(body: &str) -> Option<String> {
    let chars: Vec<char> = body.chars().collect();
    let mut i = 0;
    let mut depth = 0usize;
    // Duplicate top-level keys keep the last value, like the
    // strict parse above: the verdict must not depend on
    // whether the cap cut the body. A last duplicate whose
    // value is not a string therefore clears the message.
    let mut message: Option<String> = None;
    while i < chars.len() {
        match chars[i] {
            '{' | '[' => {
                depth = depth.saturating_add(1);
                i += 1;
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            '"' => {
                let (string, next, _) = read_prefix_string(&chars, i);
                if depth == 1 && string == "message" {
                    let mut j = next;
                    while j < chars.len() && chars[j].is_whitespace() {
                        j += 1;
                    }
                    if j < chars.len() && chars[j] == ':' {
                        j += 1;
                        while j < chars.len() && chars[j].is_whitespace() {
                            j += 1;
                        }
                        if j < chars.len() && chars[j] == '"' {
                            let (value, after, _) = read_prefix_string(&chars, j);
                            message = Some(value);
                            i = after;
                            continue;
                        }
                        // A non-string value is not a message,
                        // and as the last duplicate it clears
                        // any earlier one: keep scanning from
                        // the value for a later duplicate.
                        message = None;
                        i = j;
                        continue;
                    }
                }
                i = next;
            }
            _ => {
                i += 1;
            }
        }
    }
    message
}

/// True when a `Retry-After` value is well-formed: delay
/// seconds (a non-negative integer) or an HTTP-date. Anything
/// else — empty, signed, prose — is not a signal at all.
fn valid_retry_after(value: &str) -> bool {
    let value = value.trim();
    (!value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value.parse::<u64>().is_ok())
        || time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc2822)
            .is_ok()
}

/// The header half of the 403 rate-limit signal, over
/// `(name, value)` pairs in arrival order (the first
/// occurrence of each name decides, like `HeaderMap::get`; a
/// `None` value is a non-UTF8 occurrence, which still decides
/// and simply carries no signal):
/// an exhausted `X-RateLimit-Remaining: 0`, or a valid
/// `Retry-After` corroborated by the rate-limit header family
/// (a numeric `X-RateLimit-Remaining`, quota remaining or
/// not — GitHub's secondary limit). A bare `Retry-After`
/// never suffices: WAFs and maintenance pages send it on
/// plain 403s for every forge, and reading it as a throttle
/// would downgrade a loud forbidden to a quiet skip.
fn rate_limit_header_signal<'a>(headers: impl Iterator<Item = (&'a str, Option<&'a str>)>) -> bool {
    let mut retry_after: Option<Option<&str>> = None;
    let mut remaining: Option<Option<&str>> = None;
    for (name, value) in headers {
        if retry_after.is_none() && name.eq_ignore_ascii_case("retry-after") {
            retry_after = Some(value);
        } else if remaining.is_none() && name.eq_ignore_ascii_case("x-ratelimit-remaining") {
            remaining = Some(value);
        }
    }
    let remaining = remaining
        .flatten()
        .and_then(|value| value.trim().parse::<u64>().ok());
    remaining == Some(0)
        || (remaining.is_some() && retry_after.flatten().is_some_and(valid_retry_after))
}

/// The body half of the signal: the error's own top-level
/// `message` names the rate limit (see `error_body_message`).
fn rate_limit_body_signal(body: &str) -> bool {
    error_body_message(body).is_some_and(|message| message.to_lowercase().contains("rate limit"))
}

/// Whether a 403 is a rate limit under
/// freshcrab's own mapping: the header signal, or a body
/// whose error message names the limit. One rule for the
/// real client and the fake's freshcrab domain, so a canned
/// 403 reads the way production reads the same answer. The
/// fake's geectl domain never reads it: geectl's transport
/// maps a 403 as an auth failure, so the rule must not leak
/// there.
#[cfg(any(test, feature = "test-support"))]
fn forbidden_403_is_rate_limited<'a>(
    headers: impl Iterator<Item = (&'a str, Option<&'a str>)>,
    body: &str,
) -> bool {
    rate_limit_header_signal(headers) || rate_limit_body_signal(body)
}

/// Whether a 403 response carries a rate-limit signal (see
/// `rate_limit_header_signal` and `rate_limit_body_signal`).
/// GitHub answers a secondary rate limit — and an exhausted
/// primary quota — with 403, not 429, so the status alone
/// cannot tell a throttled token from a rejected one. The body
/// is read capped; the check keys on the signal, never on the
/// error text beyond the fixed "rate limit" phrase in the
/// error's own message: incidental help text elsewhere in the
/// body must not read as a throttle, so only a confirmed
/// throttle stops enrichment globally.
fn response_is_rate_limited(resp: &mut ureq::http::Response<ureq::Body>) -> bool {
    // No filter_map: a non-UTF8 first occurrence must still
    // decide (see `rate_limit_header_signal`), so it reaches
    // the signal as a `None` value instead of being dropped
    // for a valid duplicate behind it.
    let header_signal = rate_limit_header_signal(
        resp.headers()
            .iter()
            .map(|(name, value)| (name.as_str(), value.to_str().ok())),
    );
    if header_signal {
        return true;
    }
    use std::io::Read as _;
    let mut bytes = Vec::new();
    let _ = resp
        .body_mut()
        .as_reader()
        .take(RATE_LIMIT_BODY_CAP)
        .read_to_end(&mut bytes);
    // The cap may cut the body in the middle of a multi-byte
    // character: decoding the capped bytes lossily keeps the
    // prefix that arrived instead of dropping it whole when the
    // tail is not valid UTF-8.
    let body = String::from_utf8_lossy(&bytes);
    // The signal is the error's own message, not any text in
    // the body: a rate-limit error names the limit in its
    // `message`, while incidental help text elsewhere in the
    // body (documentation links, prose) must not read as a
    // throttle. A body cut by the cap is not well-formed JSON,
    // so a strict parse would miss a message the cap did
    // deliver: the message is read out of the prefix instead.
    rate_limit_body_signal(&body)
}

/// Map an error response to [`HttpError`]: the status decides,
/// except a 403 that carries a rate-limit signal, which is a
/// rate limit, never a forbidden (see
/// `response_is_rate_limited`) — on either path, because an
/// exhausted unauthenticated quota is the same host-wide
/// throttle as a credentialed one, while a plain 403 stays a
/// forbidden the caller may keep local. A 401 is an auth
/// rejection only on a credentialed call; unauthenticated it
/// is a plain failure. The message is a fixed string, never
/// the body text: server text never reaches an error message.
fn map_error_response(
    resp: &mut ureq::http::Response<ureq::Body>,
    credentialed: bool,
) -> HttpError {
    let status = resp.status().as_u16();
    if status == 403 && response_is_rate_limited(resp) {
        return HttpError::RateLimited("http status: 403 (rate limited)".to_string());
    }
    match status {
        400 => HttpError::BadRequest("http status: 400".to_string()),
        401 if credentialed => HttpError::AuthRejected(format!("http status: {status}")),
        403 => HttpError::Forbidden(format!("http status: {status}")),
        404 => HttpError::NotFound("http status: 404".to_string()),
        429 => HttpError::RateLimited("http status: 429".to_string()),
        _ => HttpError::Other(format!("http status: {status}")),
    }
}

/// The body of a credentialed response: a 2xx reads as the body;
/// any other status maps through the credentialed error mapper.
/// Callers build the request with `http_status_as_error(false)`
/// so the response — headers and body — survives for the
/// rate-limit check; a bare status error would lose both.
fn credentialed_body(resp: ureq::http::Response<ureq::Body>) -> Result<String, HttpError> {
    let mut resp = resp;
    if !resp.status().is_success() {
        return Err(map_error_response(&mut resp, true));
    }
    resp.body_mut()
        .read_to_string()
        .map_err(map_body_read_error)
}

/// The body of an unauthenticated response: a 2xx reads as the
/// body (capped at `max_bytes` when given, erroring instead of
/// truncating); any other status maps through the shared error
/// mapper, so a corroborated quota 403 reads rate-limited and
/// a plain 403 stays forbidden. Callers build the request with
/// `http_status_as_error(false)` so the response survives for
/// the rate-limit check.
fn public_body(
    resp: ureq::http::Response<ureq::Body>,
    max_bytes: Option<usize>,
) -> Result<String, HttpError> {
    let mut resp = resp;
    if !resp.status().is_success() {
        return Err(map_error_response(&mut resp, false));
    }
    match max_bytes {
        Some(max_bytes) => resp
            .body_mut()
            .with_config()
            .limit(max_bytes as u64)
            .read_to_string()
            .map_err(map_body_read_error),
        None => resp
            .body_mut()
            .read_to_string()
            .map_err(map_body_read_error),
    }
}

/// The body of a webhook response: a 2xx reads as the body; any
/// other status (a refused redirect included) maps to the same
/// variants `map_ureq_webhook_error` gives a transport error,
/// with a fixed message that never carries the webhook URL.
fn webhook_body(resp: ureq::http::Response<ureq::Body>) -> Result<String, HttpError> {
    let mut resp = resp;
    let status = resp.status().as_u16();
    if !resp.status().is_success() {
        return Err(match status {
            400 => HttpError::BadRequest("http status: 400".to_string()),
            403 => HttpError::Forbidden("http status: 403".to_string()),
            404 => HttpError::NotFound("http status: 404".to_string()),
            429 => HttpError::RateLimited("http status: 429".to_string()),
            _ => HttpError::Other(format!("http status: {status}")),
        });
    }
    resp.body_mut()
        .read_to_string()
        .map_err(map_body_read_error)
}

/// The value for an HTTP `Authorization: Basic ...` header. Uses the
/// `base64` crate (a direct dependency).
pub fn basic_auth_header(username: &str, password: &str) -> String {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    format!(
        "Basic {}",
        STANDARD.encode(format!("{username}:{password}"))
    )
}

/// The value for an HTTP `Authorization: Bearer ...` header.
pub fn bearer_auth_header(token: &str) -> String {
    format!("Bearer {token}")
}

/// A streamed GET: the body reader, the status, the total size
/// when the server states it (`Content-Range` on a 206,
/// `Content-Length` on a 200), and the served identity when the
/// server states one (see [`StreamIdentity`]). The dump
/// download reads ~2.6 GB through this shape instead of loading
/// the body into a String; the identity lets a resume tell
/// today's dump from yesterday's after the 04:00 UTC rollover.
pub type StreamedGet = (Box<dyn Read>, u16, Option<u64>, Option<StreamIdentity>);

/// A synchronous HTTP client. Returns response bodies as strings.
///
/// `get` is the unauthenticated read (collectors, the OBS public API).
/// The authenticated calls are for the OBS API endpoints that 401
/// without credentials: `get_auth` (the open-submit-request search) and
/// `post` (filing a submit request). `get_bearer` is the token-authenticated
/// read for the forge APIs that take a bearer token. Credentials are passed
/// per call and live outside the client, so collector requests stay
/// unauthenticated. Every credentialed path (`get_keyed`, `get_auth`,
/// `get_bearer`, `get_header`, `post` with auth, and the webhook
/// `post_json`, whose URL carries the secret) refuses redirects in the
/// real client: ureq forwards custom headers across a redirect, so
/// following one could deliver the credential to the target host. A
/// 3xx on those paths is an error, never a followed hop. The
/// unauthenticated `get`/`get_stream`/`post` keep following redirects
/// (collector and dump URLs rely on it).
pub trait HttpClient {
    /// Opt in to concurrent watcher GETs. Stateful clients may require serial reads.
    fn for_parallel_gets(&self) -> Option<&(dyn HttpClient + Sync)> {
        None
    }

    fn get(&self, url: &str) -> Result<String, HttpError>;

    /// A GET whose body is capped at `max_bytes`: a longer body is
    /// an error, never a truncated body a parser could read as
    /// complete. The default delegates to `get` and checks the
    /// length after the read (fakes and test doubles); the real
    /// client caps the read itself, so an oversized body is never
    /// loaded whole.
    fn get_bounded(&self, url: &str, max_bytes: usize) -> Result<String, HttpError> {
        let body = self.get(url)?;
        if body.len() > max_bytes {
            return Err(HttpError::BodyTooLarge(format!(
                "response body exceeds {max_bytes} bytes"
            )));
        }
        Ok(body)
    }

    /// A GET whose URL itself carries the credential (the
    /// Bugzilla API key travels as a query parameter): a 401 is
    /// an auth rejection and a 403 a forbidden, like the other
    /// credentialed calls — never the unauthenticated read's
    /// plain failure, which would hide a rejected key as a down
    /// forge. The default refuses, like `get_auth` /
    /// `get_bearer`: delegating to `get` would send the
    /// credential but downgrade the status mapping, hiding
    /// the rejection. Real clients map the status typed.
    fn get_keyed(&self, url: &str) -> Result<String, HttpError> {
        let _ = url;
        Err(HttpError::Other(
            "keyed reads are not supported by this client".to_string(),
        ))
    }

    /// Stream a GET body without loading it into memory: the
    /// Repology database dump is ~2.6 GB compressed and is parsed
    /// in a stream, so it must never pass through `get` (which
    /// reads the whole body into a String). `range_from` resumes a
    /// partial download: `Some(offset)` sends `Range: bytes=offset-`
    /// and the server answers 206, or 200 when it ignores ranges.
    /// Returns the reader, the status, and the total size when the
    /// server states it (`Content-Range` on a 206, `Content-Length`
    /// on a 200). The default implementation refuses: a client
    /// that cannot stream must say so instead of loading the body.
    fn get_stream(&self, url: &str, range_from: Option<u64>) -> Result<StreamedGet, HttpError> {
        let _ = (url, range_from);
        Err(HttpError::Other(
            "streaming reads are not supported by this client".to_string(),
        ))
    }

    /// A GET with HTTP Basic auth. The default refuses, like
    /// `get_header`: a client that cannot send the credential
    /// must say so instead of reading unauthenticated — an
    /// anonymous read of a credentialed endpoint is never the
    /// fallback. Fakes that model auth override it.
    fn get_auth(&self, url: &str, username: &str, password: &str) -> Result<String, HttpError> {
        let _ = (url, username, password);
        Err(HttpError::Other(
            "basic-auth reads are not supported by this client".to_string(),
        ))
    }

    /// A GET with a bearer token (`Authorization: Bearer <token>`).
    /// The default refuses, like `get_header`: ignoring the
    /// token and reading anonymously is never the fallback.
    /// Fakes that model auth override it. The token is never
    /// logged and never appears in an error.
    fn get_bearer(&self, url: &str, token: &str) -> Result<String, HttpError> {
        let _ = (url, token);
        Err(HttpError::Other(
            "bearer reads are not supported by this client".to_string(),
        ))
    }

    /// A GET with one caller-named credential header (Redmine's
    /// `X-Redmine-API-Key`). The default refuses: a client that
    /// cannot send the header must say so instead of reading
    /// unauthenticated — an anonymous read of a credentialed
    /// endpoint is never the fallback. The value is never logged
    /// and never appears in an error.
    fn get_header(&self, url: &str, name: &str, value: &str) -> Result<String, HttpError> {
        let _ = (url, name, value);
        Err(HttpError::Other(
            "header reads are not supported by this client".to_string(),
        ))
    }

    /// A POST with a body. `auth` is an optional (username, password)
    /// for HTTP Basic auth; None sends no `Authorization` header.
    /// Returns the response body as a string.
    fn post(&self, url: &str, body: &str, auth: Option<(&str, &str)>) -> Result<String, HttpError>;

    /// A POST with a JSON body (no auth). The default refuses:
    /// delegating to `post` would send `application/xml` (the
    /// OBS filing path's content type), which webhooks reject
    /// — a silently wrong send. The real client and the fake
    /// send/record `Content-Type: application/json`.
    fn post_json(&self, url: &str, body: &str) -> Result<String, HttpError> {
        let _ = (url, body);
        Err(HttpError::Other(
            "json posts are not supported by this client".to_string(),
        ))
    }

    /// A POST with a JSON body and a bearer token (the GitHub and
    /// GitLab act surface). The default refuses, like
    /// `get_bearer`: sending the body without the credential, or
    /// the credential over a redirect, is never the fallback.
    /// The token is never logged and never appears in an error.
    fn post_json_bearer(&self, url: &str, body: &str, token: &str) -> Result<String, HttpError> {
        let _ = (url, body, token);
        Err(HttpError::Other(
            "bearer json posts are not supported by this client".to_string(),
        ))
    }
}

fn public_pypi(url: &str) -> bool {
    // The origin (scheme, host, port) and the no-userinfo /
    // no-query / no-fragment policy come from the `url` crate:
    // a lookalike host, a userinfo, a query, or a dot segment
    // no longer needs a hand-rolled prefix to be caught. The
    // path shape and the package-name charset stay as explicit
    // checks on the raw path, so a percent-encoded name still
    // reads as written. The host match is case-insensitive and
    // the default port is the same origin, as DNS says.
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    if parsed.scheme() != "https"
        || parsed.host_str() != Some("pypi.org")
        || parsed.port().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return false;
    }
    let mut segments = parsed.path().split('/');
    if segments.next() != Some("") || segments.next() != Some("pypi") {
        return false;
    }
    let Some(name) = segments.next() else {
        return false;
    };
    if segments.next() != Some("json") || segments.next().is_some() {
        return false;
    }
    (1..=200).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

struct ValidatedBody {
    header: &'static str,
    validator: String,
    body: String,
}

impl ValidatedBody {
    fn matches(&self, headers: &HeaderMap) -> bool {
        fixed_variant(headers)
            && ((!headers.contains_key("etag") && !headers.contains_key("last-modified"))
                || validator(headers) == Some((self.header, &self.validator)))
    }
}

fn fixed_variant(headers: &HeaderMap) -> bool {
    // Only these negotiation headers stay fixed across this agent's public GETs.
    headers.get_all("vary").iter().all(|v| {
        v.to_str().is_ok_and(|s| {
            s.split(',').all(|field| {
                matches!(
                    field.trim().to_ascii_lowercase().as_str(),
                    "accept" | "accept-encoding"
                )
            })
        })
    })
}

fn storable(headers: &HeaderMap) -> bool {
    headers.get_all("cache-control").iter().all(|v| {
        v.to_str().is_ok_and(|s| {
            let s = s.to_ascii_lowercase();
            !s.contains("no-store") && !s.contains("private")
        })
    }) && !headers.contains_key("set-cookie")
}

fn validator(headers: &HeaderMap) -> Option<(&'static str, &str)> {
    if let Some(tag) = headers.get("etag") {
        let tag = tag.to_str().ok()?;
        let opaque = tag
            .strip_prefix("W/")
            .unwrap_or(tag)
            .strip_prefix('"')?
            .strip_suffix('"')?;
        return (tag.len() <= 256
            && opaque.bytes().all(|b| b > b' ' && b != b'"')
            && headers.get_all("etag").iter().count() == 1)
            .then_some(("if-none-match", tag));
    }
    let date = headers.get("last-modified")?.to_str().ok()?;
    (date.len() == 29
        && date.ends_with(" GMT")
        && headers.get_all("last-modified").iter().count() == 1
        && time::OffsetDateTime::parse(date, &time::format_description::well_known::Rfc2822)
            .is_ok())
    .then_some(("if-modified-since", date))
}

/// Counters for the public-PyPI revalidation cache: what a sweep
/// reused, what it refetched, and what the 128-slot cap turned away.
/// The counters are the measurement behind the cache-turnover
/// question — hit rate after watch-list churn, duplicate fetches
/// under concurrent same-URL requests, and unconditional retries
/// after a conditional leg — so an eviction or timeout policy can be
/// chosen from numbers instead of guesses. The cache itself is
/// unchanged: still 128 slots, still no eviction, still one timeout
/// per request leg.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PypiCacheStats {
    /// `get_pypi` calls.
    pub requests: u64,
    /// 304s that reused the cached body.
    pub hits: u64,
    /// Calls with no cached entry (unconditional fetch).
    pub misses: u64,
    /// Conditional requests answered with a 2xx status (the cached
    /// validator no longer validates, so the body is replaced).
    /// HTTP error statuses never count here: ureq surfaces 4xx/5xx
    /// as `Err(StatusCode)` and `get_pypi` returns them as errors.
    /// The count lands once the replacement body has been read — a
    /// 200 whose body never arrives counts nothing — but it does not
    /// wait for admission: a conditional 200 counts even with
    /// `no-store`, where the body is served but never stored.
    pub stale: u64,
    /// Unconditional retries issued after the conditional leg did
    /// not reuse the cache: a 412, a redirect, or a 304 whose
    /// validator does not match — including a 304 whose `Vary`
    /// lists a field this client never varies on.
    pub retries: u64,
    /// `remember` calls turned away because the cache is full.
    pub refused: u64,
}

impl PypiCacheStats {
    /// Share of requests served from the cache (`hits / requests`);
    /// 0.0 before the first request.
    pub fn hit_rate(&self) -> f64 {
        if self.requests == 0 {
            0.0
        } else {
            self.hits as f64 / self.requests as f64
        }
    }
}

/// Total budget for one streamed transfer: the Repology dump is
/// ~2.6 GB, so a healthy slower transfer runs far past the agent's
/// 30 s global deadline. Six hours admits a sustained ~120 KB/s
/// while still bounding a transfer that drips forever; a stall
/// with no progress at all is bounded separately by
/// [`STREAM_STALL_CAP`].
const STREAM_TRANSFER_BUDGET: std::time::Duration = std::time::Duration::from_secs(6 * 60 * 60);

/// Longest a streamed transfer may go without a single transport
/// read completing: past this the read fails as a timeout instead
/// of hanging the sweep on a stalled peer.
const STREAM_STALL_CAP: std::time::Duration = std::time::Duration::from_secs(60);

/// ureq's default `read_to_string` cap: a plain `get` body past
/// 10 MiB errors instead of reading whole. A caller whose body
/// legitimately runs past it reads through `get_bounded` with a
/// bound sized for that body; the PyPI cache path takes the same
/// bound so its read is capped at the caller's limit, never at
/// this default by accident.
const DEFAULT_BODY_LIMIT: usize = 10 * 1024 * 1024;

/// The real client, backed by ureq. Holds one agent (built once, with a
/// 30s global timeout) so connections are reused across requests.
pub struct UreqClient {
    agent: ureq::Agent,
    pypi: Mutex<HashMap<String, ValidatedBody>>,
    stats: Mutex<PypiCacheStats>,
    /// Total budget for one streamed transfer (see
    /// [`STREAM_TRANSFER_BUDGET`]).
    stream_transfer_budget: std::time::Duration,
    /// Longest a streamed transfer may go without progress (see
    /// [`STREAM_STALL_CAP`]).
    stream_stall_cap: std::time::Duration,
}

impl UreqClient {
    pub fn new() -> Self {
        UreqClient {
            pypi: Mutex::default(),
            stats: Mutex::default(),
            stream_transfer_budget: STREAM_TRANSFER_BUDGET,
            stream_stall_cap: STREAM_STALL_CAP,
            agent: ureq::Agent::config_builder()
                .timeout_global(Some(std::time::Duration::from_secs(30)))
                .build()
                .into(),
        }
    }

    /// A snapshot of the PyPI cache counters (see [`PypiCacheStats`]).
    pub fn pypi_cache_stats(&self) -> PypiCacheStats {
        *self.stats.lock().unwrap()
    }

    fn get_pypi(&self, url: &str, max_bytes: usize) -> Result<String, HttpError> {
        self.stats.lock().unwrap().requests += 1;
        let request = || self.agent.get(url).header("User-Agent", USER_AGENT);
        let unconditional = || {
            request()
                .config()
                .save_redirect_history(true)
                .http_status_as_error(false)
                .build()
                .call()
                .map_err(map_ureq_error)
        };
        let cached = self.pypi.lock().unwrap().remove(url);
        // A conditional 2xx replaces the cached body, but only once
        // that body has been read — counting at the match arm below
        // would also count a 200 whose body never arrives.
        let mut stale_pending = false;
        let mut response = if let Some(entry) = cached {
            // ureq forwards custom headers across redirects. Restart bare instead.
            match request()
                .header(entry.header, entry.validator.as_str())
                .config()
                .max_redirects(0)
                .http_status_as_error(false)
                .build()
                .call()
            {
                Ok(r) if r.status() == 304 && entry.matches(r.headers()) => {
                    // The cached body answers only within the
                    // caller's bound: past it the read errors like
                    // an oversized fresh body, and a storable entry
                    // goes back for a caller whose bound admits it.
                    if entry.body.len() > max_bytes {
                        if storable(r.headers()) {
                            self.remember(url, entry);
                        }
                        return Err(HttpError::BodyTooLarge(format!(
                            "response body exceeds {max_bytes} bytes"
                        )));
                    }
                    self.stats.lock().unwrap().hits += 1;
                    if !storable(r.headers()) {
                        return Ok(entry.body);
                    }
                    let body = entry.body.clone();
                    self.remember(url, entry);
                    return Ok(body);
                }
                Ok(r) if r.status() == 412 || r.status().is_redirection() => {
                    self.stats.lock().unwrap().retries += 1;
                    unconditional()?
                }
                Ok(r) => {
                    stale_pending = true;
                    r
                }
                Err(e) => return Err(map_ureq_error(e)),
            }
        } else {
            self.stats.lock().unwrap().misses += 1;
            unconditional()?
        };
        if response.status() == 304 {
            return Err(HttpError::Other("unexpected 304".into()));
        }
        if !response.status().is_success() {
            return Err(map_error_response(&mut response, false));
        }
        // The read itself is capped at the caller's bound: a body
        // past it errors during the read, never loads whole and
        // fails a length check after.
        let body = response
            .body_mut()
            .with_config()
            .limit(max_bytes as u64)
            .read_to_string()
            .map_err(map_body_read_error)?;
        if stale_pending {
            self.stats.lock().unwrap().stale += 1;
        }
        if response.status() == 200
            && body.len() <= 128 * 1024
            && response.get_redirect_history().is_none_or(|h| h.len() == 1)
            && fixed_variant(response.headers())
            && storable(response.headers())
            && let Some((header, value)) = validator(response.headers())
        {
            self.remember(
                url,
                ValidatedBody {
                    header,
                    validator: value.to_owned(),
                    body: body.clone(),
                },
            );
        }
        Ok(body)
    }

    fn remember(&self, url: &str, entry: ValidatedBody) {
        let mut cache = self.pypi.lock().unwrap();
        if cache.len() < 128 {
            cache.insert(url.to_owned(), entry);
        } else {
            self.stats.lock().unwrap().refused += 1;
        }
    }
}

impl Default for UreqClient {
    fn default() -> Self {
        UreqClient::new()
    }
}

impl HttpClient for UreqClient {
    fn for_parallel_gets(&self) -> Option<&(dyn HttpClient + Sync)> {
        Some(self)
    }

    fn get(&self, url: &str) -> Result<String, HttpError> {
        if public_pypi(url) {
            return self.get_pypi(url, DEFAULT_BODY_LIMIT);
        }
        let resp = self
            .agent
            .get(url)
            .header("User-Agent", USER_AGENT)
            .config()
            .http_status_as_error(false)
            .build()
            .call()
            .map_err(map_ureq_error)?;
        public_body(resp, None)
    }

    fn get_bounded(&self, url: &str, max_bytes: usize) -> Result<String, HttpError> {
        if public_pypi(url) {
            // The PyPI cache path takes the caller's bound: its
            // read (and a cached body answering a 304) is capped
            // at `max_bytes`, not at plain `get`'s default.
            return self.get_pypi(url, max_bytes);
        }
        // The agent's 30 s global deadline still applies: this is
        // a bounded collector read, not a streamed transfer, so it
        // does not take the stream budget. The cap counts decoded
        // bytes and a body past it errors instead of truncating.
        let resp = self
            .agent
            .get(url)
            .header("User-Agent", USER_AGENT)
            .config()
            .http_status_as_error(false)
            .build()
            .call()
            .map_err(map_ureq_error)?;
        public_body(resp, Some(max_bytes))
    }

    fn get_keyed(&self, url: &str) -> Result<String, HttpError> {
        // The credential travels in the URL query: refuse
        // redirects like the header-credentialed paths, so a
        // 3xx can never carry the request (or a Location
        // echoing the key) to another host.
        let resp = self
            .agent
            .get(url)
            .header("User-Agent", USER_AGENT)
            .config()
            .max_redirects(0)
            .http_status_as_error(false)
            .build()
            .call()
            .map_err(map_ureq_auth_error)?;
        credentialed_body(resp)
    }

    fn get_stream(&self, url: &str, range_from: Option<u64>) -> Result<StreamedGet, HttpError> {
        let mut request = self.agent.get(url).header("User-Agent", USER_AGENT);
        if let Some(from) = range_from {
            request = request.header("Range", format!("bytes={from}-"));
        }
        // Streams carry their own timeouts, not the agent's 30 s
        // global deadline: a multi-GB dump transfer runs far past
        // it, so this request replaces it with the stream transfer
        // budget, and each transport read is bounded by the stall
        // cap — a slow progressing body completes, a stalled one
        // fails as a timeout instead of hanging the sweep.
        let mut response = request
            .config()
            .timeout_global(Some(self.stream_transfer_budget))
            .timeout_per_read(Some(self.stream_stall_cap))
            .http_status_as_error(false)
            .build()
            .call()
            .map_err(map_ureq_error)?;
        if !response.status().is_success() {
            return Err(map_error_response(&mut response, false));
        }
        let status = response.status().as_u16();
        let total = total_size(response.headers(), range_from.is_some());
        let identity = stream_identity(&response, url);
        let reader = response.into_body().into_reader();
        Ok((Box::new(reader), status, total, identity))
    }

    fn get_auth(&self, url: &str, username: &str, password: &str) -> Result<String, HttpError> {
        let resp = self
            .agent
            .get(url)
            .header("User-Agent", USER_AGENT)
            .header("Authorization", basic_auth_header(username, password))
            .config()
            // ureq forwards the Authorization header across
            // redirects: refuse to follow, like `get_header`.
            .max_redirects(0)
            .http_status_as_error(false)
            .build()
            .call()
            .map_err(map_ureq_auth_error)?;
        credentialed_body(resp)
    }

    fn get_bearer(&self, url: &str, token: &str) -> Result<String, HttpError> {
        let resp = self
            .agent
            .get(url)
            .header("User-Agent", USER_AGENT)
            .header("Authorization", bearer_auth_header(token))
            .config()
            .max_redirects(0)
            .http_status_as_error(false)
            .build()
            .call()
            .map_err(map_ureq_auth_error)?;
        credentialed_body(resp)
    }

    fn get_header(&self, url: &str, name: &str, value: &str) -> Result<String, HttpError> {
        let resp = self
            .agent
            .get(url)
            .header("User-Agent", USER_AGENT)
            .header(name, value)
            .config()
            // ureq forwards custom headers across redirects: a
            // redirect would deliver the credential header to
            // the target host. Refuse to follow; a 3xx maps
            // through `credentialed_body` as an error.
            .max_redirects(0)
            .http_status_as_error(false)
            .build()
            .call()
            .map_err(map_ureq_auth_error)?;
        credentialed_body(resp)
    }

    fn post(&self, url: &str, body: &str, auth: Option<(&str, &str)>) -> Result<String, HttpError> {
        let mut req = self
            .agent
            .post(url)
            .header("User-Agent", USER_AGENT)
            .header("Content-Type", "application/xml");
        if let Some((username, password)) = auth {
            req = req.header("Authorization", basic_auth_header(username, password));
        }
        // Only a credentialed POST can be an auth rejection: without
        // credentials a 401 is a plain failure and a 403 a forbidden
        // (the same split as `get` vs `get_auth`). A credentialed
        // POST reads the error
        // response, like the credentialed GETs, so a 403 that carries
        // a rate-limit signal maps to a rate limit, never an auth
        // rejection.
        if auth.is_some() {
            let resp = req
                .config()
                .max_redirects(0)
                .http_status_as_error(false)
                .build()
                .send(body)
                .map_err(map_ureq_auth_error)?;
            return credentialed_body(resp);
        }
        let resp = req
            .config()
            .http_status_as_error(false)
            .build()
            .send(body)
            .map_err(map_ureq_error)?;
        public_body(resp, None)
    }

    fn post_json(&self, url: &str, body: &str) -> Result<String, HttpError> {
        // The webhook secret travels in the URL path: refuse
        // redirects, so the send can never be re-aimed at
        // another host. The caller validates the URL is
        // https (see `notify`); the transport refuses the
        // redirect regardless of scheme.
        let resp = self
            .agent
            .post(url)
            .header("User-Agent", USER_AGENT)
            .header("Content-Type", "application/json")
            .config()
            .max_redirects(0)
            .http_status_as_error(false)
            .build()
            .send(body)
            .map_err(|e| map_ureq_webhook_error(url, e))?;
        webhook_body(resp)
    }

    fn post_json_bearer(&self, url: &str, body: &str, token: &str) -> Result<String, HttpError> {
        // A credentialed send refuses redirects, like the
        // credentialed GETs: ureq forwards custom headers across
        // redirects, so following one would deliver the token to
        // the target host. The status mapping is the credentialed
        // one, so a 401 is an auth rejection and a corroborated
        // 403 throttle reads as a rate limit.
        let resp = self
            .agent
            .post(url)
            .header("User-Agent", USER_AGENT)
            .header("Content-Type", "application/json")
            .header("Authorization", bearer_auth_header(token))
            .config()
            .max_redirects(0)
            .http_status_as_error(false)
            .build()
            .send(body)
            .map_err(map_ureq_auth_error)?;
        credentialed_body(resp)
    }
}

/// A fake client for tests: maps URLs to canned (status, body)
/// responses, and records the POSTs made (url + body) so tests can
/// assert on them. `with` / `with_post` mean a 200; `with_status` /
/// `with_post_status` can any status, so 401 (an auth rejection
/// only on a credentialed call), 403 (forbidden, or a
/// corroborated rate limit), 404, 429 and 500 are
/// representable instead of only bodies.
/// JSON POSTs are recorded separately (`posted_json`), so tests can
/// assert a send took the `post_json` path (`Content-Type:
/// application/json` on the real client) instead of the XML `post`
/// path.
#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
pub struct FakeHttpClient {
    responses: HashMap<String, (u16, String)>,
    /// Sequenced canned GET bodies by URL: each credentialed
    /// GET pops the next body, the last one repeats. Models a
    /// source that moves between two reads of the same URL.
    response_sequences: Mutex<HashMap<String, std::collections::VecDeque<String>>>,
    /// Byte bodies for `get_stream` tests: a zstd dump fixture is
    /// not valid UTF-8, so it cannot live in `responses` (String).
    bytes_responses: HashMap<String, (u16, Vec<u8>)>,
    /// Served identities for `get_stream` tests (`ETag` /
    /// `Last-Modified` / final URI): the dump downloader records
    /// the identity with its partial file and restarts when it
    /// changes.
    stream_identities: HashMap<String, StreamIdentity>,
    post_responses: HashMap<String, (u16, String)>,
    /// Response headers for canned GETs, by URL: the fake's
    /// model of a header-carrying answer (a GitHub 403
    /// throttle), so the credentialed 403 mapping reads the
    /// same signal production reads.
    response_headers: HashMap<String, Vec<(String, String)>>,
    /// Response headers for canned POSTs, by URL, like
    /// `response_headers` for the POST path.
    post_response_headers: HashMap<String, Vec<(String, String)>>,
    put_responses: HashMap<String, (u16, String)>,
    delete_responses: HashMap<String, (u16, String)>,
    /// URLs whose header read fails as non-UTF-8: the fake's model
    /// of geectl's strict-UTF-8 transport refusal. The byte path
    /// still serves the canned body, so a caller that falls back
    /// to bytes on a UTF-8 failure can be tested.
    invalid_utf8: Mutex<HashSet<String>>,
    /// URLs whose GET stalls: the fake sleeps 60 s before
    /// answering, modelling a forge whose response read never
    /// returns inside the deadline.
    stalled: Mutex<HashSet<String>>,
    /// URLs whose GET waits the scripted duration before
    /// answering: a slow-but-answering forge, for deadline
    /// checks that must fire between fan-out reads.
    delays: Mutex<HashMap<String, std::time::Duration>>,
    /// Fired once when a stalled GET starts sleeping, if a test
    /// registered a signal: the handshake that proves the
    /// stalled thread entered the stall, so a test timing another
    /// call need not guess from a settle sleep.
    stall_signal: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    posted: Mutex<Vec<(String, String)>>,
    posted_json: Mutex<Vec<(String, String)>>,
    posted_auth: Mutex<Vec<bool>>,
    authed_gets: Mutex<Vec<String>>,
    bearer_gets: Mutex<Vec<String>>,
    /// URLs whose bearer reads require one token: the token a test
    /// supplies as the fixture for that URL. Only the fixture value
    /// is stored — a presented token is never recorded, so nothing
    /// a caller sends can leak into test output.
    bearer_required: Mutex<HashMap<String, String>>,
    /// (url, header name) pairs fetched with a credential header,
    /// in order. The header value is never recorded.
    header_gets: Mutex<Vec<(String, String)>>,
    /// URLs whose header read requires one (name, value) pair: the
    /// fixture a test supplies for that URL. Only the fixture is
    /// stored — a presented value is never recorded.
    header_required: Mutex<HashMap<String, (String, String)>>,
    gets: Mutex<Vec<String>>,
    puts: Mutex<Vec<(String, String)>>,
    deletes: Mutex<Vec<String>>,
}

#[cfg(any(test, feature = "test-support"))]
impl FakeHttpClient {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with(self, url: &str, body: &str) -> Self {
        self.with_status(url, 200, body)
    }

    /// Can a sequence of GET bodies for `url`: successive
    /// credentialed GETs serve successive bodies, the last
    /// repeats — a source moving between reads.
    pub fn with_sequence(self, url: &str, bodies: &[&str]) -> Self {
        self.response_sequences.lock().unwrap().insert(
            url.to_string(),
            bodies.iter().map(|body| body.to_string()).collect(),
        );
        self
    }

    fn sequenced_body(&self, url: &str) -> Option<String> {
        let mut sequences = self.response_sequences.lock().unwrap();
        let queue = sequences.get_mut(url)?;
        if queue.len() > 1 {
            queue.pop_front()
        } else {
            queue.front().cloned()
        }
    }

    /// Add a canned response with an explicit status for a GET to `url`.
    /// Re-canning a URL replaces the whole canned answer, headers
    /// included: stale response headers from an earlier can must
    /// not leak into the new one.
    pub fn with_status(mut self, url: &str, status: u16, body: &str) -> Self {
        self.responses
            .insert(url.to_string(), (status, body.to_string()));
        self.response_headers.remove(url);
        self
    }

    /// Add a canned GET response with response headers: a 403
    /// carrying the GitHub throttle headers reads rate-limited,
    /// credentialed or not, exactly as production maps it; a
    /// bare `Retry-After` stays forbidden.
    pub fn with_status_headers(
        self,
        url: &str,
        status: u16,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Self {
        // Status first: `with_status` clears stale headers, so
        // the new headers land after it.
        let mut this = self.with_status(url, status, body);
        this.response_headers.insert(
            url.to_string(),
            headers
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
        );
        this
    }

    /// Add a canned byte response for `get_stream` to `url`: the
    /// dump download serves bytes, and a zstd fixture is not valid
    /// UTF-8, so it cannot be canned with `with` / `with_status`.
    pub fn with_bytes(mut self, url: &str, status: u16, body: Vec<u8>) -> Self {
        self.bytes_responses.insert(url.to_string(), (status, body));
        self
    }

    /// Serve a validator identity with a streamed response for
    /// `get_stream` to `url`: the dump downloader records it
    /// with the partial file, so a test can serve a different
    /// dump under a different identity and pin the rollover
    /// restart.
    pub fn with_stream_identity(mut self, url: &str, identity: &str) -> Self {
        self.stream_identities
            .insert(url.to_string(), StreamIdentity::validator(identity));
        self
    }

    /// Serve a URI identity (a redirect target with no
    /// validator) with a streamed response for `get_stream` to
    /// `url`: it proves a changed dump when it changes, never
    /// an unchanged one.
    pub fn with_stream_uri_identity(mut self, url: &str, identity: &str) -> Self {
        self.stream_identities
            .insert(url.to_string(), StreamIdentity::uri(identity));
        self
    }

    /// Add a canned response served only to the bearer token
    /// `token`: any other token reads an auth rejection (401), the
    /// way the real forge rejects a token that does not belong to
    /// it. A test that needs the token-to-host binding pins it this
    /// way — a swapped token fails the poll instead of passing
    /// silently. The required token is a fixture value the test
    /// supplies, never a presented token recorded from a request.
    pub fn with_bearer(self, url: &str, token: &str, body: &str) -> Self {
        self.bearer_required
            .lock()
            .unwrap()
            .insert(url.to_string(), token.to_string());
        self.with(url, body)
    }

    /// Add a canned response served only to the credential header
    /// `name: value`: any other header reads an auth rejection
    /// (401), the way the real forge rejects a key that does not
    /// belong to it. The required pair is a fixture value the test
    /// supplies, never a presented value recorded from a request.
    pub fn with_header(self, url: &str, name: &str, value: &str, body: &str) -> Self {
        self.header_required
            .lock()
            .unwrap()
            .insert(url.to_string(), (name.to_string(), value.to_string()));
        self.with(url, body)
    }

    /// Mark `url` as a non-UTF-8 body for the header read: a
    /// `get_with_headers` on it fails with the transport's
    /// strict-UTF-8 refusal, while the byte path still serves the
    /// canned body. Models a legacy-encoded file, which the
    /// header read refuses but the byte read returns.
    pub fn with_invalid_utf8(self, url: &str) -> Self {
        self.invalid_utf8.lock().unwrap().insert(url.to_string());
        self
    }

    /// Mark `url` as stalled: a GET to it sleeps 60 s before
    /// answering, modelling a forge whose response read never
    /// returns inside the deadline. The sleep is bounded, so a
    /// caller without a deadline fails the test after a minute
    /// instead of hanging the suite.
    pub fn with_stalled(self, url: &str) -> Self {
        self.stalled.lock().unwrap().insert(url.to_string());
        self
    }

    /// Register a signal fired when a stalled GET starts sleeping:
    /// a test that spawns a stalled GET waits on the matching
    /// receiver instead of sleeping a fixed settle, so the test
    /// fails loudly if the thread never starts instead of passing
    /// vacuously over a GET that was never stalled.
    pub fn with_stall_signal(self, signal: std::sync::mpsc::Sender<()>) -> Self {
        *self.stall_signal.lock().unwrap() = Some(signal);
        self
    }

    /// Sleep 60 s when `url` is stalled, modelling a response read
    /// that never returns inside the deadline.
    fn stall_if_stalled(&self, url: &str) {
        // Copy the check out before the sleep: the sleep must
        // never run with the stalled-set lock held, or every
        // other GET-family call would block for the whole stall.
        // Only get/get_auth/get_bearer consult the stalled set;
        // post/put/delete never take the lock, so they are
        // unaffected either way.
        let stalled = self.stalled.lock().unwrap().contains(url);
        if stalled {
            if let Some(signal) = self.stall_signal.lock().unwrap().as_ref() {
                let _ = signal.send(());
            }
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
        let delay = self.delays.lock().unwrap().get(url).copied();
        if let Some(delay) = delay {
            std::thread::sleep(delay);
        }
    }

    /// Mark `url` as slow: a GET to it waits `delay` before
    /// answering, modelling a forge read that returns after
    /// a caller's deadline has passed.
    pub fn with_delay(self, url: &str, delay: std::time::Duration) -> Self {
        self.delays.lock().unwrap().insert(url.to_string(), delay);
        self
    }

    /// Reject a read of a bearer-required URL that does not
    /// present the required token: the canned body serves only
    /// that token, on every GET path. The error variant follows
    /// the presenting path: a credentialed read reads a 401 as
    /// an auth rejection, an unauthenticated read as a plain
    /// failure, matching the real client's status mapping.
    fn check_bearer_required(
        &self,
        url: &str,
        presented: Option<&str>,
        credentialed: bool,
    ) -> Result<(), HttpError> {
        let required = self.bearer_required.lock().unwrap().get(url).cloned();
        match required {
            Some(required) if presented != Some(required.as_str()) => {
                let message = format!("http status: 401 for {url}");
                Err(if credentialed {
                    HttpError::AuthRejected(message)
                } else {
                    HttpError::Other(message)
                })
            }
            _ => Ok(()),
        }
    }

    /// Reject a read of a header-required URL that does not
    /// present the required (name, value) pair: the canned body
    /// serves only that pair, on every GET path — a plain or
    /// differently-credentialed read of the URL is an auth
    /// rejection, never the body.
    fn check_header_required(
        &self,
        url: &str,
        presented: Option<(&str, &str)>,
    ) -> Result<(), HttpError> {
        let required = self.header_required.lock().unwrap().get(url).cloned();
        match required {
            Some((name, value)) if presented != Some((name.as_str(), value.as_str())) => Err(
                HttpError::AuthRejected(format!("http status: 401 for {url}")),
            ),
            _ => Ok(()),
        }
    }

    /// Record a POST and serve its canned response:
    /// `credentialed` decides the status mapping, so a canned
    /// 401/403 on a credentialed POST is an auth failure, and
    /// `freshcrab_403_rule` decides whether a 403 may read
    /// as a corroborated throttle — freshcrab's own POSTs
    /// yes, the geectl domain's and the webhook's never.
    fn post_canned(
        &self,
        url: &str,
        body: &str,
        credentialed: bool,
        freshcrab_403_rule: bool,
    ) -> Result<String, HttpError> {
        self.posted_auth.lock().unwrap().push(credentialed);
        self.posted
            .lock()
            .unwrap()
            .push((url.to_string(), body.to_string()));
        canned(
            &self.post_responses,
            Some(&self.post_response_headers),
            url,
            "no canned POST response",
            credentialed,
            freshcrab_403_rule,
        )
    }

    /// Add a canned response for a POST to `url`.
    pub fn with_post(self, url: &str, body: &str) -> Self {
        self.with_post_status(url, 200, body)
    }

    /// Add a canned response with an explicit status for a POST to `url`.
    /// Re-canning clears stale POST response headers, like
    /// `with_status` for GETs.
    pub fn with_post_status(mut self, url: &str, status: u16, body: &str) -> Self {
        self.post_responses
            .insert(url.to_string(), (status, body.to_string()));
        self.post_response_headers.remove(url);
        self
    }

    /// Add a canned POST response with response headers, like
    /// `with_status_headers` for the POST path.
    pub fn with_post_status_headers(
        self,
        url: &str,
        status: u16,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Self {
        let mut this = self.with_post_status(url, status, body);
        this.post_response_headers.insert(
            url.to_string(),
            headers
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
        );
        this
    }

    /// Add a canned response for a PUT to `url`.
    pub fn with_put(self, url: &str, body: &str) -> Self {
        self.with_put_status(url, 200, body)
    }

    /// Add a canned response with an explicit status for a PUT to `url`.
    pub fn with_put_status(mut self, url: &str, status: u16, body: &str) -> Self {
        self.put_responses
            .insert(url.to_string(), (status, body.to_string()));
        self
    }

    /// Add a canned response for a DELETE to `url`.
    pub fn with_delete(self, url: &str, body: &str) -> Self {
        self.with_delete_status(url, 200, body)
    }

    /// Add a canned response with an explicit status for a DELETE to `url`.
    pub fn with_delete_status(mut self, url: &str, status: u16, body: &str) -> Self {
        self.delete_responses
            .insert(url.to_string(), (status, body.to_string()));
        self
    }

    /// The POSTs made through this client, as (url, body) pairs, in
    /// order. Tests assert on this; production never calls it.
    pub fn posted(&self) -> Vec<(String, String)> {
        self.posted.lock().unwrap().clone()
    }

    /// The JSON POSTs made through this client, as (url, body)
    /// pairs, in order — the `post_json` path, which the real
    /// client sends as `Content-Type: application/json`. Tests
    /// assert on this; production never calls it.
    pub fn posted_json(&self) -> Vec<(String, String)> {
        self.posted_json.lock().unwrap().clone()
    }

    /// Whether each recorded POST carried credentials, in order
    /// (parallel to `posted()`). Tests assert the filing POST was
    /// authenticated; production leaves it unused.
    pub fn posted_auth(&self) -> Vec<bool> {
        self.posted_auth.lock().unwrap().clone()
    }

    /// The PUTs made through this client, as (url, body) pairs, in
    /// order. Tests assert on this; production never calls it.
    pub fn puts(&self) -> Vec<(String, String)> {
        self.puts.lock().unwrap().clone()
    }

    /// The DELETE requests made through this client, as URLs, in order.
    /// Tests assert on this; production never calls it.
    pub fn deletes(&self) -> Vec<String> {
        self.deletes.lock().unwrap().clone()
    }

    /// Serve one unauthenticated canned GET:
    /// `freshcrab_403_rule` decides whether a corroborated
    /// quota 403 reads rate-limited — freshcrab's own reads
    /// yes, the geectl domain's never.
    fn get_canned(&self, url: &str, freshcrab_403_rule: bool) -> Result<String, HttpError> {
        self.stall_if_stalled(url);
        self.gets.lock().unwrap().push(url.to_string());
        self.check_header_required(url, None)?;
        self.check_bearer_required(url, None, false)?;
        canned(
            &self.responses,
            Some(&self.response_headers),
            url,
            "no canned response",
            false,
            freshcrab_403_rule,
        )
    }

    /// Serve one credentialed canned GET: record the URL in
    /// `authed_gets` and map the canned status as an
    /// authenticated call (a 401 is an auth rejection).
    /// `freshcrab_403_rule` decides whether a 403 may read as
    /// a corroborated throttle: freshcrab's `get_auth` yes,
    /// the geectl domain's Basic/Signature arms never. Neither
    /// records the credential itself.
    fn get_authed_canned(&self, url: &str, freshcrab_403_rule: bool) -> Result<String, HttpError> {
        self.stall_if_stalled(url);
        self.authed_gets.lock().unwrap().push(url.to_string());
        self.check_header_required(url, None)?;
        self.check_bearer_required(url, None, true)?;
        if let Some(body) = self.sequenced_body(url) {
            return Ok(body);
        }
        canned(
            &self.responses,
            Some(&self.response_headers),
            url,
            "no canned response",
            true,
            freshcrab_403_rule,
        )
    }

    /// Serve one bearer canned GET: record the URL in
    /// `bearer_gets` (never the token) and map the canned
    /// status as a credentialed call. `freshcrab_403_rule`
    /// decides whether a 403 may read as a corroborated
    /// throttle: freshcrab's `get_bearer` yes, the geectl
    /// domain's Bearer arm never.
    fn get_bearer_canned(
        &self,
        url: &str,
        token: &str,
        freshcrab_403_rule: bool,
    ) -> Result<String, HttpError> {
        self.stall_if_stalled(url);
        self.bearer_gets.lock().unwrap().push(url.to_string());
        self.check_header_required(url, None)?;
        self.check_bearer_required(url, Some(token), true)?;
        if let Some(body) = self.sequenced_body(url) {
            return Ok(body);
        }
        canned(
            &self.responses,
            Some(&self.response_headers),
            url,
            "no canned response",
            true,
            freshcrab_403_rule,
        )
    }

    /// The URLs fetched with Basic or Signature auth, in order.
    pub fn authed_gets(&self) -> Vec<String> {
        self.authed_gets.lock().unwrap().clone()
    }

    /// The URLs fetched with a bearer token, in order. Only the URL
    /// is recorded, never the token. Tests assert on this; production
    /// never calls it.
    pub fn bearer_gets(&self) -> Vec<String> {
        self.bearer_gets.lock().unwrap().clone()
    }

    /// The (url, header name) pairs fetched with a credential
    /// header, in order. Only the name is recorded, never the
    /// value. Tests assert on this; production never calls it.
    pub fn header_gets(&self) -> Vec<(String, String)> {
        self.header_gets.lock().unwrap().clone()
    }

    /// The URLs fetched with plain GETs, in order. Tests assert on
    /// this so a collector that queries the wrong URL cannot pass
    /// on a canned 404 for the right one; production never calls it.
    pub fn gets(&self) -> Vec<String> {
        self.gets.lock().unwrap().clone()
    }
}

/// Truncate `body` to the `Range: bytes=0-N` header's range (an
/// inclusive end, so N + 1 bytes): the fake's model of a server
/// answering 206 to a ranged read. A missing, malformed, or
/// non-zero-based Range leaves the body whole. A cut that lands
/// mid-character fails with the transport's strict-UTF-8 refusal
/// instead of rounding: production's header read fails the whole
/// read on invalid UTF-8, so rounding would model a body the
/// server never sends.
#[cfg(any(test, feature = "test-support"))]
fn truncate_to_range(
    body: &str,
    headers: &[(&str, &str)],
) -> Result<String, geectl::error::GeectlError> {
    let Some(range) = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("range"))
        .map(|(_, value)| *value)
    else {
        return Ok(body.to_string());
    };
    let Some(end) = range
        .strip_prefix("bytes=0-")
        .and_then(|n| n.parse::<usize>().ok())
    else {
        return Ok(body.to_string());
    };
    let limit = end.saturating_add(1);
    if limit >= body.len() {
        return Ok(body.to_string());
    }
    if !body.is_char_boundary(limit) {
        let err = std::str::from_utf8(&body.as_bytes()[..limit]).unwrap_err();
        return Err(geectl::error::GeectlError::new(
            geectl::error::ErrorKind::ServerError,
            format!("response body is not valid UTF-8: {err}"),
        ));
    }
    Ok(body[..limit].to_string())
}

/// The refusal geectl's transport gives a bare SSH key
/// presented as HTTP credentials: Signature credentials carry
/// a username beside the key and authenticate; the key alone
/// does not.
#[cfg(any(test, feature = "test-support"))]
fn ssh_key_http_refusal() -> geectl::error::GeectlError {
    geectl::error::GeectlError::new(
        geectl::error::ErrorKind::MissingCredentials,
        "HTTP accepts Basic, Bearer token, or Signature credentials; an SSH key alone cannot authenticate it",
    )
}

/// Whether geectl credentials authenticate an HTTP request:
/// Basic, Bearer, and Signature do, None does not, and a
/// bare SSH key is refused, matching geectl's transport.
#[cfg(any(test, feature = "test-support"))]
fn geectl_credentialed(
    credentials: &geectl::auth::Credentials,
) -> Result<bool, geectl::error::GeectlError> {
    match credentials {
        geectl::auth::Credentials::Basic { .. }
        | geectl::auth::Credentials::Bearer { .. }
        | geectl::auth::Credentials::Signature { .. } => Ok(true),
        geectl::auth::Credentials::None => Ok(false),
        geectl::auth::Credentials::SshKey { .. } => Err(ssh_key_http_refusal()),
    }
}

/// Turn a canned (status, body) pair into the `HttpClient` result:
/// 2xx is the body, 404 is a not-found, 429 is a rate limit, and any
/// other status is a plain failure — except a 403, which is a
/// forbidden on either path unless `freshcrab_403_rule` applies
/// freshcrab's corroborated-throttle rule and the signal is
/// present (an exhausted unauthenticated quota is the same
/// host-wide throttle as a credentialed one), and on a
/// credentialed call (`auth` true) a 401 is an auth rejection.
/// The geectl domain
/// passes the rule off: geectl's transport reads a 403 as an
/// auth failure, and freshcrab's rule must not leak there. A
/// missing canned response is a plain failure. The status
/// mapping mirrors the real client's, so a test that cans a 429
/// exercises the same variant production reads.
#[cfg(any(test, feature = "test-support"))]
fn canned(
    responses: &HashMap<String, (u16, String)>,
    headers: Option<&HashMap<String, Vec<(String, String)>>>,
    url: &str,
    missing: &str,
    auth: bool,
    freshcrab_403_rule: bool,
) -> Result<String, HttpError> {
    let Some((status, body)) = responses.get(url) else {
        return Err(HttpError::Other(format!("{missing} for {url}")));
    };
    match *status {
        200..=299 => Ok(body.clone()),
        400 => Err(HttpError::BadRequest(format!(
            "http status: {status} for {url}"
        ))),
        401 if auth => Err(HttpError::AuthRejected(format!(
            "http status: {status} for {url}"
        ))),
        403 => {
            // The 403 mapping is production's, either path: a
            // corroborated throttle signal (headers or the
            // error message) reads rate-limited, a bare
            // Retry-After or a plain denial reads forbidden.
            let canned_headers: &[(String, String)] = headers
                .and_then(|headers| headers.get(url))
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if freshcrab_403_rule
                && forbidden_403_is_rate_limited(
                    canned_headers
                        .iter()
                        .map(|(name, value)| (name.as_str(), Some(value.as_str()))),
                    body,
                )
            {
                Err(HttpError::RateLimited(format!(
                    "http status: {status} (rate limited) for {url}"
                )))
            } else {
                Err(HttpError::Forbidden(format!(
                    "http status: {status} for {url}"
                )))
            }
        }
        404 => Err(HttpError::NotFound(format!(
            "http status: {status} for {url}"
        ))),
        429 => Err(HttpError::RateLimited(format!(
            "http status: {status} for {url}"
        ))),
        _ => Err(HttpError::Other(format!("http status: {status} for {url}"))),
    }
}

/// A client modelling the real client's body caps over one canned
/// body: plain `get` refuses past ureq's 10 MiB `read_to_string`
/// default, `get_bounded` refuses past the caller's bound. A
/// collector reading an every-version registry body through plain
/// `get` fails against this double exactly as it fails live on a
/// large package, where `FakeHttpClient` would serve the body
/// whole and hide the cap.
#[cfg(test)]
pub(crate) struct DefaultCappedHttpClient {
    body: String,
}

#[cfg(test)]
impl DefaultCappedHttpClient {
    pub(crate) fn new(body: String) -> Self {
        DefaultCappedHttpClient { body }
    }
}

#[cfg(test)]
impl HttpClient for DefaultCappedHttpClient {
    fn get(&self, _url: &str) -> Result<String, HttpError> {
        if self.body.len() > DEFAULT_BODY_LIMIT {
            return Err(HttpError::BodyTooLarge(format!(
                "response body exceeds {DEFAULT_BODY_LIMIT} bytes"
            )));
        }
        Ok(self.body.clone())
    }

    fn get_bounded(&self, _url: &str, max_bytes: usize) -> Result<String, HttpError> {
        if self.body.len() > max_bytes {
            return Err(HttpError::BodyTooLarge(format!(
                "response body exceeds {max_bytes} bytes"
            )));
        }
        Ok(self.body.clone())
    }

    fn post(
        &self,
        _url: &str,
        _body: &str,
        _auth: Option<(&str, &str)>,
    ) -> Result<String, HttpError> {
        Err(HttpError::Other("post not supported".to_string()))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl HttpClient for FakeHttpClient {
    fn post_json(&self, url: &str, body: &str) -> Result<String, HttpError> {
        // The JSON path is recorded apart from `post`: a send that
        // regresses to the XML `post` (which the real client sends
        // as `application/xml`, rejected by webhooks) must not pass
        // a test asserting on the JSON path. The POST is still
        // recorded in `posted` too, so existing assertions on all
        // POSTs keep working.
        self.posted_json
            .lock()
            .unwrap()
            .push((url.to_string(), body.to_string()));
        // The webhook mapping carries no quota rule: a 403
        // stays forbidden however it is corroborated, like
        // `webhook_body` on the real client.
        self.post_canned(url, body, false, false)
    }

    fn post_json_bearer(&self, url: &str, body: &str, token: &str) -> Result<String, HttpError> {
        // Only the (url, body) pair is recorded, never the token.
        // The status mapping is the credentialed one with the
        // freshcrab 403 rule, like the real client.
        let _ = token;
        self.posted_json
            .lock()
            .unwrap()
            .push((url.to_string(), body.to_string()));
        self.post_canned(url, body, true, true)
    }

    fn get(&self, url: &str) -> Result<String, HttpError> {
        self.get_canned(url, true)
    }

    fn get_keyed(&self, url: &str) -> Result<String, HttpError> {
        self.stall_if_stalled(url);
        self.gets.lock().unwrap().push(url.to_string());
        self.check_header_required(url, None)?;
        self.check_bearer_required(url, None, true)?;
        if let Some(body) = self.sequenced_body(url) {
            return Ok(body);
        }
        canned(
            &self.responses,
            Some(&self.response_headers),
            url,
            "no canned response",
            true,
            true,
        )
    }

    fn get_stream(&self, url: &str, range_from: Option<u64>) -> Result<StreamedGet, HttpError> {
        self.stall_if_stalled(url);
        self.gets.lock().unwrap().push(url.to_string());
        self.check_header_required(url, None)?;
        self.check_bearer_required(url, None, false)?;
        // The status mapping mirrors `canned`, so a test that cans a
        // 400 or a 429 exercises the same variant production reads —
        // but the body stays bytes: a dump fixture is not UTF-8 text.
        let (status, bytes): (u16, &[u8]) =
            if let Some((status, body)) = self.bytes_responses.get(url) {
                (*status, body)
            } else if let Some((status, body)) = self.responses.get(url) {
                (*status, body.as_bytes())
            } else {
                return Err(HttpError::Other(format!("no canned response for {url}")));
            };
        match status {
            200..=299 => {
                let total = bytes.len() as u64;
                let identity = self.stream_identities.get(url).cloned();
                match range_from {
                    None => Ok((
                        Box::new(std::io::Cursor::new(bytes.to_vec())),
                        status,
                        Some(total),
                        identity,
                    )),
                    Some(from) if from < total => Ok((
                        Box::new(std::io::Cursor::new(bytes[from as usize..].to_vec())),
                        206,
                        Some(total),
                        identity,
                    )),
                    Some(_) => Err(HttpError::Other(format!("http status: 416 for {url}"))),
                }
            }
            400 => Err(HttpError::BadRequest(format!(
                "http status: {status} for {url}"
            ))),
            403 => {
                let canned_headers: &[(String, String)] = self
                    .response_headers
                    .get(url)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                if forbidden_403_is_rate_limited(
                    canned_headers
                        .iter()
                        .map(|(name, value)| (name.as_str(), Some(value.as_str()))),
                    &String::from_utf8_lossy(bytes),
                ) {
                    Err(HttpError::RateLimited(format!(
                        "http status: {status} (rate limited) for {url}"
                    )))
                } else {
                    Err(HttpError::Forbidden(format!(
                        "http status: {status} for {url}"
                    )))
                }
            }
            404 => Err(HttpError::NotFound(format!(
                "http status: {status} for {url}"
            ))),
            429 => Err(HttpError::RateLimited(format!(
                "http status: {status} for {url}"
            ))),
            _ => Err(HttpError::Other(format!("http status: {status} for {url}"))),
        }
    }

    fn get_auth(&self, url: &str, username: &str, password: &str) -> Result<String, HttpError> {
        let _ = (username, password);
        self.get_authed_canned(url, true)
    }

    fn get_bearer(&self, url: &str, token: &str) -> Result<String, HttpError> {
        // Only the URL is recorded, never the token: the token is a
        // credential, and a recorded token would leak into test
        // output on a failure. The canned status mapping is the
        // credentialed one, like `get_auth`: a 401 is an auth
        // rejection, a 403 a forbidden or a corroborated
        // throttle. A URL with a required token rejects any other
        // token first: the required token is a fixture the test
        // supplied, not a presented token recorded here.
        self.get_bearer_canned(url, token, true)
    }

    fn get_header(&self, url: &str, name: &str, value: &str) -> Result<String, HttpError> {
        // Only the (url, header name) pair is recorded, never the
        // value: the value is a credential. The canned status
        // mapping is the credentialed one, like `get_auth`.
        self.stall_if_stalled(url);
        self.header_gets
            .lock()
            .unwrap()
            .push((url.to_string(), name.to_string()));
        self.check_header_required(url, Some((name, value)))?;
        self.check_bearer_required(url, None, true)?;
        if let Some(body) = self.sequenced_body(url) {
            return Ok(body);
        }
        canned(
            &self.responses,
            Some(&self.response_headers),
            url,
            "no canned response",
            true,
            true,
        )
    }

    fn post(&self, url: &str, body: &str, auth: Option<(&str, &str)>) -> Result<String, HttpError> {
        self.post_canned(url, body, auth.is_some(), true)
    }
}

/// Implement geectl's HTTP client for the fake, so the geectl OBS
/// client can run against canned responses in tests. This is NOT
/// `#[cfg(test)]`: integration tests link the library without
/// `cfg(test)`, so a test-gated impl would be invisible to them and
/// `tests/test_sr.rs` could not build a geectl client over the fake.
/// Production leaves this impl unused — the binary builds a geectl
/// `UreqClient` for the OBS client.
#[cfg(any(test, feature = "test-support"))]
impl geectl::http::HttpClient for FakeHttpClient {
    fn get(&self, url: &str) -> Result<String, geectl::error::GeectlError> {
        self.get_canned(url, false)
            .map_err(|e| crate::error::http_to_geectl(&e))
    }

    fn get_with(
        &self,
        url: &str,
        credentials: &geectl::auth::Credentials,
    ) -> Result<String, geectl::error::GeectlError> {
        match credentials {
            geectl::auth::Credentials::Basic { .. } => {
                // Records the URL in `authed_gets` and models a
                // 401/403 as an auth failure, exactly as
                // geectl's transport does — freshcrab's
                // corroborated-403 throttle rule stays off in
                // this domain.
                self.get_authed_canned(url, false)
                    .map_err(|e| crate::error::http_to_geectl(&e))
            }
            geectl::auth::Credentials::Bearer { token } => {
                // Records the URL in `bearer_gets` and enforces
                // a bearer-required fixture, exactly as the
                // production path presents the token; the 403
                // mapping is geectl's, not freshcrab's.
                self.get_bearer_canned(url, token.expose(), false)
                    .map_err(|e| crate::error::http_to_geectl(&e))
            }
            // No credentials: a plain unauthenticated read,
            // matching geectl's transport, which passes
            // `Credentials::None` through to a plain GET. The
            // no-credentials MissingCredentials refusal is raised
            // by `ObsClient` methods before any HTTP call, so
            // the fake leaves it unproduced.
            geectl::auth::Credentials::None => self
                .get_canned(url, false)
                .map_err(|e| crate::error::http_to_geectl(&e)),
            // Signature credentials authenticate the request
            // (the transport signs the server's challenge), so
            // the fake records an authed get and models a
            // 401/403 as an auth rejection, like Basic.
            geectl::auth::Credentials::Signature { .. } => self
                .get_authed_canned(url, false)
                .map_err(|e| crate::error::http_to_geectl(&e)),
            geectl::auth::Credentials::SshKey { .. } => Err(ssh_key_http_refusal()),
        }
    }

    fn get_bytes(
        &self,
        url: &str,
        credentials: &geectl::auth::Credentials,
    ) -> Result<Vec<u8>, geectl::error::GeectlError> {
        // The canned body as bytes: the dispatch gate reads
        // `.changes` files through the byte path, so the fake
        // serves them instead of the trait's refusing default.
        // The credentials decide the status mapping, like
        // `get_with` above: a canned 401/403 on a credentialed
        // call is an auth failure, matching production — a plain
        // `get` would read it as a network error instead.
        <Self as geectl::http::HttpClient>::get_with(self, url, credentials)
            .map(|body| body.into_bytes())
    }

    fn get_with_headers(
        &self,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<String, geectl::error::GeectlError> {
        // A Range read models the server's 206: the canned body is
        // truncated to the requested byte range, so a caller that
        // bounds its read cannot pass on a full body the server
        // would never have sent. Any other header set reads the
        // whole canned body, exactly as the trait default does.
        // A URL marked non-UTF-8 fails the header read with the
        // transport's strict-UTF-8 refusal (the byte path still
        // serves the canned body, see `with_invalid_utf8`); a
        // Range cut that lands mid-character fails the same way.
        if self.invalid_utf8.lock().unwrap().contains(url) {
            self.gets.lock().unwrap().push(url.to_string());
            return Err(geectl::error::GeectlError::new(
                geectl::error::ErrorKind::ServerError,
                "response body is not valid UTF-8: invalid utf-8 sequence of 1 bytes from index 0",
            ));
        }
        let body = <Self as geectl::http::HttpClient>::get_with(
            self,
            url,
            &geectl::auth::Credentials::None,
        )?;
        truncate_to_range(&body, headers)
    }

    fn get_bytes_with_headers(
        &self,
        url: &str,
        credentials: &geectl::auth::Credentials,
        _headers: &[(&str, &str)],
        max_bytes: usize,
    ) -> Result<Vec<u8>, geectl::error::GeectlError> {
        // The capped byte read, net effect: the canned body as
        // bytes (a URL marked non-UTF-8 still serves, like
        // `get_bytes`), refusing past `max_bytes` with
        // `ContentTooLarge` — the kind geectl's transport
        // raises when the ranged body proves the file over the
        // cap. Credentials decide the status mapping, like
        // `get_with`.
        let body =
            <Self as geectl::http::HttpClient>::get_with(self, url, credentials)?.into_bytes();
        if body.len() > max_bytes {
            return Err(geectl::error::GeectlError::new(
                geectl::error::ErrorKind::ContentTooLarge,
                format!("response body exceeds the {max_bytes}-byte cap"),
            ));
        }
        Ok(body)
    }

    fn post(
        &self,
        url: &str,
        body: &str,
        credentials: &geectl::auth::Credentials,
    ) -> Result<String, geectl::error::GeectlError> {
        let credentialed = geectl_credentialed(credentials)?;
        self.post_canned(url, body, credentialed, false)
            .map_err(|e| crate::error::http_to_geectl(&e))
    }

    // The remaining methods are unused by freshcrab's OBS flows (the
    // public reads, the open-SR search, the filing POST, the
    // hygiene removals and the broker executor tests only need
    // `get`, `get_with`, `get_bytes`, `get_to_file`, `post`,
    // `put`, `put_file`, `put_bytes`, and `delete`): they fail
    // with a clear message instead of silently succeeding.
    fn post_json(&self, url: &str, _body: &str) -> Result<String, geectl::error::GeectlError> {
        Err(geectl::error::GeectlError::new(
            geectl::error::ErrorKind::NetworkError,
            format!("no canned post_json response for {url}"),
        ))
    }

    fn post_json_with(
        &self,
        url: &str,
        _body: &str,
        _credentials: &geectl::auth::Credentials,
    ) -> Result<String, geectl::error::GeectlError> {
        Err(geectl::error::GeectlError::new(
            geectl::error::ErrorKind::NetworkError,
            format!("no canned post_json_with response for {url}"),
        ))
    }

    fn post_text(
        &self,
        url: &str,
        _body: &str,
        _credentials: &geectl::auth::Credentials,
    ) -> Result<String, geectl::error::GeectlError> {
        Err(geectl::error::GeectlError::new(
            geectl::error::ErrorKind::NetworkError,
            format!("no canned post_text response for {url}"),
        ))
    }

    fn put_json_with(
        &self,
        url: &str,
        _body: &str,
        _credentials: &geectl::auth::Credentials,
    ) -> Result<String, geectl::error::GeectlError> {
        Err(geectl::error::GeectlError::new(
            geectl::error::ErrorKind::NetworkError,
            format!("no canned put_json_with response for {url}"),
        ))
    }

    fn patch_json_with(
        &self,
        url: &str,
        _body: &str,
        _credentials: &geectl::auth::Credentials,
    ) -> Result<String, geectl::error::GeectlError> {
        Err(geectl::error::GeectlError::new(
            geectl::error::ErrorKind::NetworkError,
            format!("no canned patch_json_with response for {url}"),
        ))
    }

    fn put(
        &self,
        url: &str,
        body: &str,
        credentials: &geectl::auth::Credentials,
    ) -> Result<String, geectl::error::GeectlError> {
        let credentialed = geectl_credentialed(credentials)?;
        self.puts
            .lock()
            .unwrap()
            .push((url.to_string(), body.to_string()));
        canned(
            &self.put_responses,
            None,
            url,
            "no canned put response",
            credentialed,
            false,
        )
        .map_err(|e| crate::error::http_to_geectl(&e))
    }

    fn get_to_file(
        &self,
        url: &str,
        credentials: &geectl::auth::Credentials,
        path: &std::path::Path,
    ) -> Result<u64, geectl::error::GeectlError> {
        // The uncapped download is the capped one with a cap
        // no canned body reaches: the broker executor tests
        // download checkouts and RPMs through this route, and
        // sharing the capped write path keeps the exclusive
        // creation, write and error mapping identical instead
        // of a second copy drifting from it.
        <Self as geectl::http::HttpClient>::get_to_file_capped(
            self,
            url,
            credentials,
            path,
            u64::MAX,
        )
    }

    fn get_to_file_capped(
        &self,
        url: &str,
        credentials: &geectl::auth::Credentials,
        path: &std::path::Path,
        max_bytes: u64,
    ) -> Result<u64, geectl::error::GeectlError> {
        // The shared fake download write path (`get_to_file`
        // delegates here with `u64::MAX`), net effect: a canned
        // body over the cap refuses with `ContentTooLarge`
        // before the file is created, like a declared length
        // over the cap in the real transport, so an oversized
        // response leaves no file; at or under the cap the
        // body is created exclusively like the real transport,
        // so a pre-existing destination refuses instead of
        // being overwritten.
        let body =
            <Self as geectl::http::HttpClient>::get_with(self, url, credentials)?.into_bytes();
        if body.len() as u64 > max_bytes {
            return Err(geectl::error::GeectlError::new(
                geectl::error::ErrorKind::ContentTooLarge,
                format!("response body exceeds the {max_bytes}-byte cap"),
            ));
        }
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| {
                // An existing destination is `AlreadyExists`,
                // like the real transport's exclusive create —
                // capped and uncapped alike, since both ride
                // this path.
                let kind = if e.kind() == std::io::ErrorKind::AlreadyExists {
                    geectl::error::ErrorKind::AlreadyExists
                } else {
                    geectl::error::ErrorKind::InternalError
                };
                geectl::error::GeectlError::new(
                    kind,
                    format!("cannot create {}: {e}", path.display()),
                )
            })?;
        use std::io::Write;
        file.write_all(&body).map_err(|e| {
            geectl::error::GeectlError::new(
                geectl::error::ErrorKind::InternalError,
                format!("cannot write {}: {e}", path.display()),
            )
        })?;
        Ok(body.len() as u64)
    }

    fn put_file(
        &self,
        url: &str,
        body: &str,
        credentials: &geectl::auth::Credentials,
    ) -> Result<String, geectl::error::GeectlError> {
        // A source-file PUT serves the canned PUT response and
        // records like `put`: the broker commit test uploads
        // through this route.
        <Self as geectl::http::HttpClient>::put(self, url, body, credentials)
    }

    fn put_bytes(
        &self,
        url: &str,
        body: &[u8],
        credentials: &geectl::auth::Credentials,
    ) -> Result<String, geectl::error::GeectlError> {
        <Self as geectl::http::HttpClient>::put(
            self,
            url,
            &String::from_utf8_lossy(body),
            credentials,
        )
    }

    fn delete(
        &self,
        url: &str,
        credentials: &geectl::auth::Credentials,
    ) -> Result<String, geectl::error::GeectlError> {
        let credentialed = geectl_credentialed(credentials)?;
        self.deletes.lock().unwrap().push(url.to_string());
        canned(
            &self.delete_responses,
            None,
            url,
            "no canned delete response",
            credentialed,
            false,
        )
        .map_err(|e| crate::error::http_to_geectl(&e))
    }

    fn delete_json_with(
        &self,
        url: &str,
        _body: &str,
        _credentials: &geectl::auth::Credentials,
    ) -> Result<String, geectl::error::GeectlError> {
        Err(geectl::error::GeectlError::new(
            geectl::error::ErrorKind::NetworkError,
            format!("no canned delete_json_with response for {url}"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_agent_carries_version_and_repository() {
        // The watcher was refused 403 by DistroWatch with a stale
        // version and the old repository URL — and the same stale
        // agent went to Repology, whose terms require a descriptive
        // agent naming the client. The agent is built from the
        // manifest, so it cannot go stale again.
        assert_eq!(
            USER_AGENT,
            format!(
                "freshcrab/{} (https://github.com/geckonia/freshcrab)",
                env!("CARGO_PKG_VERSION")
            )
        );
        assert!(!USER_AGENT.contains("scarabeusiv"));
    }

    /// Bound for I/O on a socket a scripted test server accepted:
    /// the 10 s matches the accept loop's missing-request guard.
    const ACCEPTED_SOCKET_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

    /// Bound for one capture-server read (head or body): the real
    /// client sends a short JSON body, so anything past this is a
    /// misbehaving peer, not a real request. Mirrors webui's
    /// MAX_REQUEST_BYTES / MAX_BODY_BYTES (64 KiB each).
    const CAPTURE_MAX_BYTES: usize = 64 * 1024;

    /// Sets the shared shutdown flag when dropped: the client side
    /// of a scripted test holds one, so a server blocked in its
    /// accept loop stops waiting whether the test passes or its
    /// first assertion fails — the flag is set on panic unwind
    /// too, so a failing test does not wait out the server's
    /// missing-request deadline before the scoped join returns.
    struct ShutdownGuard(std::sync::Arc<std::sync::atomic::AtomicBool>);

    impl ShutdownGuard {
        /// Arm the guard and hand back the flag the server polls:
        /// hold the guard on the client side, move the flag into
        /// the server thread.
        fn arm() -> (Self, std::sync::Arc<std::sync::atomic::AtomicBool>) {
            let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            (Self(std::sync::Arc::clone(&flag)), flag)
        }
    }

    impl Drop for ShutdownGuard {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Accept one connection, polling the non-blocking listener
    /// until a connection arrives, `deadline` passes, or
    /// `shutdown` is set — a server whose client side failed
    /// stops waiting for a request that will never come instead
    /// of running out its missing-request deadline. Returns
    /// `None` on shutdown.
    fn accept_until(
        listener: &std::net::TcpListener,
        deadline: std::time::Instant,
        shutdown: &std::sync::atomic::AtomicBool,
    ) -> Option<(std::net::TcpStream, std::net::SocketAddr)> {
        loop {
            match listener.accept() {
                Ok(pair) => return Some(pair),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if shutdown.load(std::sync::atomic::Ordering::SeqCst) {
                        return None;
                    }
                    assert!(std::time::Instant::now() < deadline, "missing test request");
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(e) => panic!("{e}"),
            }
        }
    }

    /// Accept one connection, polling the non-blocking listener
    /// until the missing-request guard fires.
    fn accept_with_deadline(listener: &std::net::TcpListener) -> std::net::TcpStream {
        // No shutdown signal: this accept never stops early.
        let never = std::sync::atomic::AtomicBool::new(false);
        accept_until(
            listener,
            std::time::Instant::now() + ACCEPTED_SOCKET_TIMEOUT,
            &never,
        )
        .map(|(socket, _)| socket)
        .expect("missing test request")
    }

    /// Bound the I/O on a socket a scripted test server accepted.
    /// The listener is non-blocking so accept() can poll for the
    /// request with a deadline — but on macOS an accepted socket
    /// inherits that mode, and the request read below then races
    /// the client's write: a read before the first bytes arrive
    /// fails with WouldBlock and panics in lines().unwrap().
    /// Restore blocking mode on the accepted socket (the listener
    /// itself stays non-blocking) and set finite read/write
    /// timeouts, so a peer that connects and never finishes its
    /// headers cannot block the server thread — and the scoped
    /// join waiting on it — forever. The read timeout is the
    /// per-read inactivity cap the caller passes (the shared
    /// bound everywhere but the silent-peer pin, which passes
    /// its own short cap); the write timeout stays the shared
    /// bound — the deadline covers reads, not writes.
    fn configure_accepted(socket: &std::net::TcpStream, inactivity_cap: std::time::Duration) {
        socket.set_nonblocking(false).unwrap();
        socket.set_read_timeout(Some(inactivity_cap)).unwrap();
        socket
            .set_write_timeout(Some(ACCEPTED_SOCKET_TIMEOUT))
            .unwrap();
        assert_eq!(socket.read_timeout().unwrap(), Some(inactivity_cap));
        assert_eq!(
            socket.write_timeout().unwrap(),
            Some(ACCEPTED_SOCKET_TIMEOUT)
        );
    }

    /// A reader that bounds each read by the time left until the
    /// deadline: the socket timeout for a read is the smaller of
    /// the remaining time and the per-read inactivity cap `cap`, so
    /// a read that starts just before the deadline cannot block
    /// for a full timeout past it. (Mirrors webui::DeadlineReader;
    /// the fixtures cannot use that one — it is private to webui.)
    struct DeadlineReader<'a> {
        inner: &'a std::net::TcpStream,
        deadline: std::time::Instant,
        cap: std::time::Duration,
    }

    impl std::io::Read for DeadlineReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let until_deadline = self
                .deadline
                .saturating_duration_since(std::time::Instant::now());
            let remaining = until_deadline.min(self.cap);
            if remaining.is_zero() {
                // The deadline is already past: a zero socket
                // timeout would make the read return WouldBlock
                // at once, which the caller would have to
                // reinterpret — report the timeout directly.
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "deadline reached",
                ));
            }
            self.inner.set_read_timeout(Some(remaining))?;
            match self.inner.read(buf) {
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) && (until_deadline <= self.cap
                        || std::time::Instant::now() >= self.deadline) =>
                {
                    // The socket timeout was the time left until
                    // the deadline, not the inactivity cap, so a
                    // read that waits it out is a deadline expiry.
                    // Report it as such, so callers see a deadline
                    // error (TimedOut, message starting with
                    // "deadline reached") whether the deadline was
                    // already past (above) or expired under the
                    // read. Without this a drip that lands on the
                    // deadline surfaces as a bare WouldBlock /
                    // TimedOut instead of a deadline error. The
                    // message keeps the socket kind so the
                    // proximate cause is not lost.
                    // When the cap bounds the read instead, the
                    // raw timeout propagates: the total deadline
                    // still holds, and the caller can tell socket
                    // inactivity from it. The post-read check
                    // covers a cap-bounded read whose return was
                    // delayed past the deadline by scheduler
                    // latency.
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("deadline reached (socket read failed with {:?})", e.kind()),
                    ))
                }
                other => other,
            }
        }
    }

    /// Bound for one scripted request head: mirrors webui's
    /// MAX_REQUEST_BYTES. Counted on raw bytes, terminators
    /// included, and checked before each chunk is appended, so
    /// one long line cannot grow the buffer past it.
    const MAX_HEADER_BYTES: usize = 64 * 1024;

    /// Read one request's headers off an accepted socket, bounded
    /// in total by `deadline` and in size by MAX_HEADER_BYTES.
    ///
    /// Two timeouts bound the read: the per-read cap `cap` on
    /// socket inactivity, and the total `deadline` on the whole
    /// head. `DeadlineReader`
    /// sets each read's timeout to the smaller of the time left
    /// until the deadline and the cap, and reports a timeout
    /// as a deadline expiry when the deadline is the binding
    /// bound, so a silent read near the deadline fails as a
    /// deadline expiry, not inactivity, while a peer that
    /// keeps sending but never finishes fails when the total
    /// `deadline` passes. The deadline bounds the whole head,
    /// not each read. The head is capped
    /// incrementally on raw bytes, terminators included: the cap is
    /// checked before each chunk is appended, so one long line
    /// cannot grow the buffer past it. (Same shape as webui's
    /// `read_request`: deadline check before every read,
    /// oversized-head refusal.)
    ///
    /// Accepted sockets inherit the listener's nonblocking mode on
    /// macOS, and a read timeout does not restore blocking: with
    /// O_NONBLOCK set, reads fail with WouldBlock instead of
    /// waiting out the timeout. configure_accepted() restores
    /// blocking mode and bounds the I/O before reading —
    /// every socket these servers write to has been read here
    /// first, so the bound applies before any write.
    ///
    /// The request body is drained (by `Content-Length`, under
    /// the same deadline) before returning: a server that writes
    /// its reply and closes with unread body bytes in the
    /// receive buffer resets the connection, and the client can
    /// lose the reply to the RST — a scripted 302 surfacing as
    /// "connection reset by peer" instead of the status. Body
    /// bytes already read past the head terminator count toward
    /// the length; only the remainder is read.
    fn read_request_headers(
        socket: &std::net::TcpStream,
        deadline: std::time::Instant,
        cap: std::time::Duration,
    ) -> String {
        use std::io::Read;
        // One shared accepted-socket setup (blocking mode, both
        // timeouts, asserted) — the same helper the probe test
        // and the capture server use — instead of inlining part
        // of it here. The read timeout it sets is a baseline:
        // DeadlineReader overrides it per read with the time
        // left until the deadline.
        configure_accepted(socket, cap);
        let mut reader = DeadlineReader {
            inner: socket,
            deadline,
            cap,
        };
        let mut head: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 4096];
        let head_end = loop {
            let n = reader.read(&mut chunk).unwrap();
            if n == 0 {
                panic!("scripted request closed before sending a complete head");
            }
            assert!(
                head.len() + n <= MAX_HEADER_BYTES,
                "scripted request head exceeded {MAX_HEADER_BYTES} bytes"
            );
            head.extend_from_slice(&chunk[..n]);
            if let Some(end) = head
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|i| i + 4)
            {
                break end;
            }
        };
        let text = String::from_utf8(head[..head_end].to_vec()).unwrap();
        let content_length = text
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        assert!(
            content_length <= MAX_HEADER_BYTES,
            "scripted request body exceeded {MAX_HEADER_BYTES} bytes"
        );
        let mut remaining = content_length.saturating_sub(head.len() - head_end);
        while remaining > 0 {
            let want = remaining.min(chunk.len());
            let n = reader.read(&mut chunk[..want]).unwrap();
            if n == 0 {
                panic!("scripted request closed before sending a complete body");
            }
            remaining -= n;
        }
        text.lines()
            .take_while(|line| !line.is_empty())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn scripted_gets(replies: &[&str], run: impl FnOnce(&UreqClient, &str)) -> Vec<String> {
        scripted_gets_timed(
            &replies
                .iter()
                .map(|reply| (*reply, std::time::Duration::ZERO))
                .collect::<Vec<_>>(),
            None,
            run,
        )
    }

    /// Like [`scripted_gets`], but each reply is sent after its delay
    /// and the client agent carries `timeout` as its global timeout
    /// (None leaves the agent without one). A reply is written
    /// best-effort: a client that timed out has already gone away.
    fn scripted_gets_timed(
        replies: &[(&str, std::time::Duration)],
        timeout: Option<std::time::Duration>,
        run: impl FnOnce(&UreqClient, &str),
    ) -> Vec<String> {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/pkg", listener.local_addr().unwrap());
        std::thread::scope(|scope| {
            let (shutdown_guard, shutdown) = ShutdownGuard::arm();
            let server = scope.spawn(move || {
                listener.set_nonblocking(true).unwrap();
                let start = std::time::Instant::now();
                // One deadline for the accepts and the header reads:
                // the accept loop and the reads share it, so a read
                // starting late cannot run a full timeout past it.
                // It covers neither the intentional reply delay nor
                // the reply write below — those run outside it.
                let deadline = start + ACCEPTED_SOCKET_TIMEOUT;
                let mut requests = Vec::new();
                for (reply, delay) in replies {
                    let Some((mut socket, _)) = accept_until(&listener, deadline, &shutdown) else {
                        // The client side failed: stop waiting for
                        // requests that will never come and return
                        // what was read.
                        break;
                    };
                    let request = read_request_headers(&socket, deadline, ACCEPTED_SOCKET_TIMEOUT);
                    std::thread::sleep(*delay);
                    let (status, rest) = reply.split_once("\r\n").unwrap();
                    let _ = write!(socket, "HTTP/1.1 {status}\r\nConnection: close\r\n{rest}");
                    requests.push(request.to_ascii_lowercase());
                }
                requests
            });
            let client = UreqClient {
                agent: ureq::Agent::config_builder()
                    .proxy(None)
                    .timeout_global(timeout)
                    .build()
                    .into(),
                ..UreqClient::new()
            };
            run(&client, &url);
            // Signal shutdown before joining: on the normal path
            // the guard would otherwise drop only after the join,
            // so a run that made fewer requests than scripted
            // leaves the server waiting out the accept deadline.
            // The count check below fails promptly instead.
            drop(shutdown_guard);
            let requests = server.join().unwrap();
            assert_eq!(
                requests.len(),
                replies.len(),
                "server saw {} of {} scripted requests",
                requests.len(),
                replies.len()
            );
            requests
        })
    }

    /// Like [`scripted_gets`], but the server reads all `threads`
    /// requests before answering any of them with a 200, then answers
    /// one follow-up request with a 304. No thread can finish — and
    /// store an entry — before every sibling has issued its request,
    /// so the burst measures concurrent same-URL behaviour with no
    /// scheduling luck involved.
    fn scripted_concurrent_gets(
        threads: usize,
        run: impl FnOnce(&UreqClient, &str),
    ) -> Vec<String> {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/pkg", listener.local_addr().unwrap());
        std::thread::scope(|scope| {
            let (shutdown_guard, shutdown) = ShutdownGuard::arm();
            let server = scope.spawn(move || {
                listener.set_nonblocking(true).unwrap();
                let start = std::time::Instant::now();
                // One deadline for the accepts and the header reads,
                // shared by both (see scripted_gets_timed) — not for
                // the reply writes below, which run outside it.
                let deadline = start + ACCEPTED_SOCKET_TIMEOUT;
                let read_request = |socket: &std::net::TcpStream| {
                    read_request_headers(socket, deadline, ACCEPTED_SOCKET_TIMEOUT)
                        .to_ascii_lowercase()
                };
                let mut sockets = Vec::with_capacity(threads);
                for _ in 0..threads {
                    let Some(pair) = accept_until(&listener, deadline, &shutdown) else {
                        // The client side failed: stop waiting for
                        // requests that will never come.
                        break;
                    };
                    sockets.push(pair);
                }
                let mut requests = Vec::with_capacity(threads + 1);
                for (socket, _) in &sockets {
                    requests.push(read_request(socket));
                }
                for (mut socket, _) in sockets {
                    // Best-effort: a client that timed out has
                    // already gone away (same as scripted_gets_timed).
                    let _ = write!(
                        socket,
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nETag: \"a\"\r\n\r\none"
                    );
                }
                if let Some((mut socket, _)) = accept_until(&listener, deadline, &shutdown) {
                    requests.push(read_request(&socket));
                    let _ = write!(
                        socket,
                        "HTTP/1.1 304 Not Modified\r\nConnection: close\r\nETag: \"a\"\r\n\r\n"
                    );
                }
                requests
            });
            let client = UreqClient {
                agent: ureq::Agent::config_builder().proxy(None).build().into(),
                ..UreqClient::new()
            };
            run(&client, &url);
            // Signal shutdown before joining: on the normal path
            // the guard would otherwise drop only after the join,
            // so a run that made fewer requests than scripted
            // leaves the server waiting out the accept deadline.
            // The count check below fails promptly instead — the
            // follow-up request is optional, so the floor is the
            // concurrent burst itself.
            drop(shutdown_guard);
            let requests = server.join().unwrap();
            assert!(
                requests.len() >= threads,
                "server saw {} of {threads} concurrent requests",
                requests.len()
            );
            requests
        })
    }

    #[test]
    fn revalidates_only_public_package_json() {
        assert!(public_pypi("https://pypi.org/pypi/foo-1.0/json"));
        // An empty userinfo is normalized away by the parser, so
        // `https://@pypi.org/...` is still the pypi.org origin:
        // the host is genuinely pypi.org, no credentials ride
        // along, and no raw spelling is retained for a trust
        // decision — so it stays accepted, unlike a non-empty
        // userinfo below.
        assert!(public_pypi("https://@pypi.org/pypi/foo/json"));
        // The origin is what matters: the host match is
        // case-insensitive and the default port is the same origin.
        assert!(public_pypi("https://PYPI.ORG/pypi/foo/json"));
        assert!(public_pypi("https://pypi.org:443/pypi/foo/json"));
        for url in [
            "https://u@pypi.org/pypi/foo/json",
            "https://pypi.org/pypi/foo/json?token=x",
            "https://pypi.org/pypi/../foo/json",
            "https://pypi.org.example/pypi/foo/json",
            "https://pypi.org:8443/pypi/foo/json",
        ] {
            assert!(!public_pypi(url));
        }
        let requests = scripted_gets(
            &[
                "200 OK\r\nETag: \"a\"\r\nVary: Accept-Encoding\r\n\r\none",
                "304 Not Modified\r\nETag: \"a\"\r\n\r\n",
                "200 OK\r\nLast-Modified: Sun, 06 Nov 1994 08:49:37 GMT\r\n\r\ntwo",
                "304 Not Modified\r\nCache-Control: public\r\nCache-Control: NO-STORE\r\n\r\n",
                "200 OK\r\nETag: \"b\"\r\nVary: *\r\n\r\nthree",
                "200 OK\r\nETag: \"c\"\r\n\r\nfour",
                "429 Too Many Requests\r\n\r\n",
            ],
            |client, url| {
                for body in ["one", "one", "two", "two", "three", "four"] {
                    assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), body);
                }
                assert!(
                    client
                        .get_pypi(url, DEFAULT_BODY_LIMIT)
                        .unwrap_err()
                        .is_rate_limited()
                );
            },
        );
        assert!(requests[1].contains("if-none-match: \"a\""));
        assert!(requests[2].contains("if-none-match: \"a\""));
        assert!(requests[3].contains("if-modified-since: sun, 06 nov 1994 08:49:37 gmt"));
        assert!(!requests[4].contains("if-"));
        assert!(!requests[5].contains("if-"));
    }

    #[test]
    fn unauthenticated_quota_403_reads_rate_limited_plain_stays_forbidden() {
        // The real client reads the error response on the
        // unauthenticated path too: a corroborated quota 403
        // (exhausted remaining, rate-limit message) is a rate
        // limit, a plain 403 stays forbidden, and a 401 stays
        // a plain failure — never an auth rejection.
        let body = r#"{"message":"API rate limit exceeded"}"#;
        scripted_gets(
            &[
                &format!(
                    "403 Forbidden\r\nX-RateLimit-Remaining: 0\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                ),
                "403 Forbidden\r\nContent-Length: 0\r\n\r\n",
                "401 Unauthorized\r\nContent-Length: 0\r\n\r\n",
            ],
            |client, url| {
                assert!(client.get(url).unwrap_err().is_rate_limited());
                assert!(client.get(url).unwrap_err().is_forbidden());
                let denied = client.get(url).unwrap_err();
                assert!(!denied.is_auth_rejected());
                assert!(!denied.is_forbidden());
            },
        );
    }

    #[test]
    fn get_bounded_caps_the_read_and_maps_status() {
        // A body at the cap reads whole; a body past it errors
        // instead of truncating, and a 404 keeps its typed mapping
        // on the bounded path.
        scripted_gets(
            &[
                "200 OK\r\nContent-Length: 5\r\n\r\nhello",
                "200 OK\r\nContent-Length: 6\r\n\r\nhello!",
                "404 Not Found\r\nContent-Length: 0\r\n\r\n",
            ],
            |client, url| {
                assert_eq!(client.get_bounded(url, 5).unwrap(), "hello");
                assert!(client.get_bounded(url, 5).is_err());
                assert!(client.get_bounded(url, 5).unwrap_err().is_not_found());
            },
        );
        // The default implementation (fakes, test doubles) caps
        // after the read with the same boundary.
        let fake = FakeHttpClient::new().with("https://example.invalid/pkg", "hello!");
        assert_eq!(
            fake.get_bounded("https://example.invalid/pkg", 6).unwrap(),
            "hello!"
        );
        assert!(fake.get_bounded("https://example.invalid/pkg", 5).is_err());
    }

    #[test]
    fn get_pypi_caps_the_read_at_the_caller_bound() {
        // A bound past plain `get`'s 10 MiB default reads a large
        // project body whole; a bound under the body errors on the
        // fresh read and on a cached body answering a 304, and the
        // refused cached body stays cached for a bound that admits
        // it (one hit counted, for the served 304 only).
        let large = "x".repeat(11 * 1024 * 1024);
        let reply = format!("200 OK\r\nContent-Length: {}\r\n\r\n{large}", large.len());
        scripted_gets(
            &[
                &reply,
                "200 OK\r\nContent-Length: 6\r\n\r\nhello!",
                "200 OK\r\nETag: \"a\"\r\nContent-Length: 5\r\n\r\nhello",
                "304 Not Modified\r\nETag: \"a\"\r\n\r\n",
                "304 Not Modified\r\nETag: \"a\"\r\n\r\n",
            ],
            |client, url| {
                assert_eq!(client.get_pypi(url, 64 * 1024 * 1024).unwrap(), large);
                assert!(client.get_pypi(url, 5).is_err());
                assert_eq!(client.get_pypi(url, 64 * 1024 * 1024).unwrap(), "hello");
                assert!(client.get_pypi(url, 2).is_err());
                assert_eq!(client.get_pypi(url, 64 * 1024 * 1024).unwrap(), "hello");
                assert_eq!(client.pypi_cache_stats().hits, 1);
            },
        );
    }

    #[test]
    fn get_stream_reads_total_and_identity_from_headers() {
        // The real client's header plumbing: a 206 carries the
        // total in Content-Range and the identity in ETag; a 200
        // carries the total in Content-Length and the identity
        // falls back to Last-Modified; with neither validator, a
        // redirect's final URI is the identity, and it is a URI
        // identity, not a validator. The dump downloader trusts
        // all three, so they are pinned against a live local
        // server, not just through the Fake.
        use std::io::Read;
        scripted_gets(
            &[
                "206 Partial Content\r\nContent-Range: bytes 10-19/100\r\nETag: \"dump-a\"\r\n\r\n0123456789",
                "200 OK\r\nContent-Length: 5\r\nLast-Modified: Wed, 16 Dec 2026 04:10:20 GMT\r\n\r\nhello",
                "302 Found\r\nLocation: /dated\r\nContent-Length: 0\r\n\r\n",
                "200 OK\r\nContent-Length: 5\r\n\r\nhello",
            ],
            |client, url| {
                let (mut reader, status, total, identity) =
                    client.get_stream(url, Some(10)).unwrap();
                assert_eq!(status, 206);
                assert_eq!(total, Some(100));
                assert_eq!(identity, Some(StreamIdentity::validator("\"dump-a\"")));
                let mut body = String::new();
                reader.read_to_string(&mut body).unwrap();
                assert_eq!(body, "0123456789");
                let (mut reader, status, total, identity) = client.get_stream(url, None).unwrap();
                assert_eq!(status, 200);
                assert_eq!(total, Some(5));
                assert_eq!(
                    identity,
                    Some(StreamIdentity::validator("Wed, 16 Dec 2026 04:10:20 GMT"))
                );
                let mut body = String::new();
                reader.read_to_string(&mut body).unwrap();
                assert_eq!(body, "hello");
                let (mut reader, status, _total, identity) = client.get_stream(url, None).unwrap();
                assert_eq!(status, 200);
                assert_eq!(
                    identity,
                    Some(StreamIdentity::uri(format!(
                        "{}/dated",
                        url.trim_end_matches("/pkg")
                    )))
                );
                let mut body = String::new();
                reader.read_to_string(&mut body).unwrap();
                assert_eq!(body, "hello");
            },
        );
    }

    /// Like [`scripted_gets_timed`], but the server drips one body
    /// in chunks with a delay before each chunk, so a slow
    /// progressing transfer (or a stalled one) can be pinned
    /// against the real client: the agent carries `agent_timeout`
    /// as its global timeout, the stream path carries
    /// `stream_budget` as its total budget and `stall_cap` as its
    /// per-read stall bound.
    fn scripted_drip_get(
        head: &str,
        chunks: &[(&[u8], std::time::Duration)],
        agent_timeout: Option<std::time::Duration>,
        stream_budget: std::time::Duration,
        stall_cap: std::time::Duration,
        run: impl FnOnce(&UreqClient, &str),
    ) {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/pkg", listener.local_addr().unwrap());
        std::thread::scope(|scope| {
            let server = scope.spawn(move || {
                listener.set_nonblocking(true).unwrap();
                let start = std::time::Instant::now();
                let deadline = start + ACCEPTED_SOCKET_TIMEOUT;
                let mut socket = accept_with_deadline(&listener);
                let _request = read_request_headers(&socket, deadline, ACCEPTED_SOCKET_TIMEOUT);
                let _ = socket.write_all(head.as_bytes());
                let _ = socket.flush();
                for (chunk, delay) in chunks {
                    std::thread::sleep(*delay);
                    let _ = socket.write_all(chunk);
                    let _ = socket.flush();
                }
            });
            let client = UreqClient {
                agent: ureq::Agent::config_builder()
                    .proxy(None)
                    .timeout_global(agent_timeout)
                    .build()
                    .into(),
                stream_transfer_budget: stream_budget,
                stream_stall_cap: stall_cap,
                ..UreqClient::new()
            };
            run(&client, &url);
            server.join().unwrap();
        });
    }

    #[test]
    fn get_stream_slow_progressing_body_survives_agent_global_timeout() {
        // The dump's multi-GB body shared the agent's 30 s
        // global deadline, so a healthy slower transfer timed out
        // inside io::copy. The stream path carries its own total
        // budget: a body that keeps progressing — each chunk inside
        // the stall cap — completes even past the agent's deadline.
        // The agent timeout is 1 s here so the test need not wait
        // out the production 30 s; the drip takes ~1.25 s. The
        // 250ms gaps keep ~750ms of margin against the 1s stall
        // cap: scheduling delay only lengthens the total past the
        // agent deadline, so the margin belongs on the gaps, not
        // on the separation.
        use std::io::Read;
        let head = "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\n";
        let chunks: &[(&[u8], std::time::Duration)] = &[
            (b"aa", std::time::Duration::from_millis(0)),
            (b"bb", std::time::Duration::from_millis(250)),
            (b"cc", std::time::Duration::from_millis(250)),
            (b"dd", std::time::Duration::from_millis(250)),
            (b"ee", std::time::Duration::from_millis(250)),
            (b"ff", std::time::Duration::from_millis(250)),
        ];
        scripted_drip_get(
            head,
            chunks,
            Some(std::time::Duration::from_secs(1)),
            std::time::Duration::from_secs(10),
            std::time::Duration::from_secs(1),
            |client, url| {
                let (mut reader, status, total, _) = client.get_stream(url, None).unwrap();
                assert_eq!(status, 200);
                assert_eq!(total, Some(12));
                let mut body = String::new();
                reader.read_to_string(&mut body).unwrap();
                assert_eq!(body, "aabbccddeeff");
            },
        );
    }

    #[test]
    fn get_stream_stalled_body_times_out() {
        // The control: a body that stops progressing fails on the
        // stall cap instead of hanging the sweep or succeeding
        // once the peer resumes. The agent carries
        // no global timeout here, so only the stall cap can fail
        // the read; the gap (3 s) is past it (1 s) and the read
        // must fail well before the peer resumes.
        use std::io::Read;
        let head = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n";
        let chunks: &[(&[u8], std::time::Duration)] = &[
            (b"aa", std::time::Duration::from_millis(0)),
            (b"bb", std::time::Duration::from_secs(3)),
        ];
        scripted_drip_get(
            head,
            chunks,
            None,
            std::time::Duration::from_secs(10),
            std::time::Duration::from_secs(1),
            |client, url| {
                let (mut reader, status, _, _) = client.get_stream(url, None).unwrap();
                assert_eq!(status, 200);
                let start = std::time::Instant::now();
                let mut body = String::new();
                let error = reader.read_to_string(&mut body).unwrap_err();
                // The body reader wraps the ureq error in an io
                // error with kind Other, so the timeout is read off
                // the inner error, not the kind.
                let is_timeout = error.get_ref().is_some_and(|inner| {
                    inner
                        .downcast_ref::<ureq::Error>()
                        .is_some_and(|e| matches!(e, ureq::Error::Timeout(_)))
                });
                assert!(
                    is_timeout,
                    "stalled read failed with {error:?}, not a timeout"
                );
                assert!(
                    start.elapsed() < std::time::Duration::from_secs(2),
                    "stalled read took {:?}, past the 1 s stall cap",
                    start.elapsed()
                );
            },
        );
    }

    #[test]
    fn cache_limits_do_not_truncate_or_refuse_fresh_responses() {
        let large = "x".repeat(128 * 1024 + 1);
        let reply = format!(
            "200 OK\r\nETag: \"big\"\r\nContent-Length: {}\r\n\r\n{large}",
            large.len()
        );
        scripted_gets(
            &[
                &reply,
                "200 OK\r\nETag: \"small\"\r\nContent-Length: 2\r\n\r\nok",
            ],
            |client, url| {
                assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), large);
                assert!(client.pypi.lock().unwrap().is_empty());
                for i in 0..128 {
                    client.remember(
                        &format!("{url}/{i}"),
                        ValidatedBody {
                            header: "if-none-match",
                            validator: "\"old\"".into(),
                            body: "old".into(),
                        },
                    );
                }
                assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "ok");
                assert_eq!(client.pypi.lock().unwrap().len(), 128);
            },
        );
    }

    #[test]
    fn incompatible_304_retries_once_without_reusing_another_package() {
        let requests = scripted_gets(
            &[
                "200 OK\r\nETag: \"a\"\r\n\r\none",
                "200 OK\r\nETag: \"a\"\r\nCache-Control: no-store\r\n\r\ntwo",
                "304 Not Modified\r\nETag: \"b\"\r\n\r\n",
                "200 OK\r\nETag: \"b\"\r\n\r\nthree",
                "412 Precondition Failed\r\n\r\n",
                "304 Not Modified\r\n\r\n",
            ],
            |client, url| {
                assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "one");
                assert_eq!(
                    client
                        .get_pypi(&format!("{url}2"), DEFAULT_BODY_LIMIT)
                        .unwrap(),
                    "two"
                );
                assert_eq!(client.pypi.lock().unwrap().len(), 1);
                assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "three");
                assert!(client.get_pypi(url, DEFAULT_BODY_LIMIT).is_err());
            },
        );
        assert!(!requests[1].contains("if-"));
        assert!(requests[2].contains("if-none-match: \"a\""));
        assert!(!requests[3].contains("if-"));
        assert!(requests[4].contains("if-none-match: \"b\""));
        assert!(!requests[5].contains("if-"));
    }

    #[test]
    fn get_header_refuses_redirects() {
        // ureq forwards custom headers across redirects, so a
        // credential header read must never follow one: the
        // 302 surfaces as an error and no second request is
        // made to the redirect target.
        let requests = scripted_gets(&["302 Found\r\nLocation: /other\r\n\r\n"], |client, url| {
            let error = client
                .get_header(url, "X-Redmine-API-Key", "key-9")
                .unwrap_err();
            assert!(error.to_string().contains("302"), "error was: {error}");
            assert!(!error.to_string().contains("key-9"));
        });
        assert_eq!(requests.len(), 1);
        assert!(requests[0].contains("x-redmine-api-key: key-9"));
    }

    #[test]
    fn credentialed_paths_refuse_redirects() {
        // ureq forwards the Authorization header across
        // redirects, so every credentialed path must refuse to
        // follow one: the 302 surfaces as an error, no second
        // request reaches the redirect target, and the
        // credential never appears in the error. The keyed
        // (Bugzilla key in the query) and webhook (secret in
        // the path) sends carry the credential in the URL, so
        // they refuse redirects on the same terms.
        let reply = "302 Found\r\nLocation: /other\r\n\r\n";

        let requests = scripted_gets(&[reply], |client, url| {
            let password = crate::test_support::fake_password();
            let error = client.get_auth(url, "user", &password).unwrap_err();
            assert!(error.to_string().contains("302"), "error was: {error}");
            assert!(!error.to_string().contains(&password));
        });
        assert_eq!(requests.len(), 1);
        assert!(requests[0].contains("authorization: basic "));

        let requests = scripted_gets(&[reply], |client, url| {
            let error = client.get_bearer(url, "tok-9").unwrap_err();
            assert!(error.to_string().contains("302"), "error was: {error}");
            assert!(!error.to_string().contains("tok-9"));
        });
        assert_eq!(requests.len(), 1);
        assert!(requests[0].contains("authorization: bearer tok-9"));

        let requests = scripted_gets(&[reply], |client, url| {
            let error = client
                .get_keyed(&format!("{url}?Bugzilla_api_key=key-9"))
                .unwrap_err();
            assert!(error.to_string().contains("302"), "error was: {error}");
            assert!(!error.to_string().contains("key-9"));
        });
        assert_eq!(requests.len(), 1);

        let requests = scripted_gets(&[reply], |client, url| {
            let password = crate::test_support::fake_password();
            let error = client
                .post(url, "<x/>", Some(("user", &password)))
                .unwrap_err();
            assert!(error.to_string().contains("302"), "error was: {error}");
            assert!(!error.to_string().contains(&password));
        });
        assert_eq!(requests.len(), 1);
        assert!(requests[0].contains("authorization: basic "));

        let requests = scripted_gets(&[reply], |client, url| {
            let error = client
                .post_json(&format!("{url}/secret-9"), "{}")
                .unwrap_err();
            assert!(error.to_string().contains("302"), "error was: {error}");
            assert!(!error.to_string().contains("secret-9"));
        });
        assert_eq!(requests.len(), 1);

        let requests = scripted_gets(&[reply], |client, url| {
            let error = client.post_json_bearer(url, "{}", "tok-9").unwrap_err();
            assert!(error.to_string().contains("302"), "error was: {error}");
            assert!(!error.to_string().contains("tok-9"));
        });
        assert_eq!(requests.len(), 1);
        assert!(requests[0].contains("authorization: bearer tok-9"));
    }

    #[test]
    fn conditional_redirect_restarts_without_validators() {
        let requests = scripted_gets(
            &[
                "200 OK\r\nETag: \"a\"\r\n\r\none",
                "302 Found\r\nLocation: /other\r\n\r\n",
                "302 Found\r\nLocation: /other\r\n\r\n",
                "200 OK\r\nETag: \"a\"\r\n\r\nother",
                "304 Not Modified\r\n\r\n",
            ],
            |client, url| {
                assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "one");
                assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "other");
                assert!(client.get_pypi(url, DEFAULT_BODY_LIMIT).is_err());
            },
        );
        assert!(requests[1].contains("if-none-match"));
        assert!(requests[2].starts_with("get /pkg "));
        assert!(requests[3].starts_with("get /other "));
        assert!(requests[2..].iter().all(|r| !r.contains("if-")));
    }

    #[test]
    fn pypi_cache_hit_rate_after_watch_list_churn() {
        // The cache holds 128 entries and never evicts, so once
        // it is full a churned watch list refetches every new URL
        // while the retained entries keep hitting. First visits are
        // cold regardless of policy, so the measurement revisits the
        // 64 new URLs: they miss again — and are refused again —
        // because the full cache never stored them, while the
        // retained entries keep hitting. The counters pin that:
        // 0% on the churned set across both visits, 100% on the
        // retained set, occupancy stuck at 128.
        let mut replies: Vec<String> = Vec::with_capacity(256);
        for i in 0..64 {
            replies.push(format!("200 OK\r\nETag: \"n{i}\"\r\n\r\nnew-{i}"));
        }
        for i in 0..64 {
            replies.push(format!("200 OK\r\nETag: \"n{i}\"\r\n\r\nnew-{i}"));
        }
        for _ in 0..128 {
            replies.push("304 Not Modified\r\nETag: \"old\"\r\n\r\n".to_string());
        }
        let refs: Vec<&str> = replies.iter().map(String::as_str).collect();
        let requests = scripted_gets(&refs, |client, url| {
            for i in 0..128 {
                client.remember(
                    &format!("{url}/{i}"),
                    ValidatedBody {
                        header: "if-none-match",
                        validator: "\"old\"".into(),
                        body: "old".into(),
                    },
                );
            }
            // A churned watch list: 64 URLs the cache has never seen.
            for i in 0..64 {
                assert_eq!(
                    client
                        .get_pypi(&format!("{url}/new-{i}"), DEFAULT_BODY_LIMIT)
                        .unwrap(),
                    format!("new-{i}")
                );
            }
            let stats = client.pypi_cache_stats();
            assert_eq!(stats.requests, 64);
            assert_eq!(stats.misses, 64);
            assert_eq!(stats.refused, 64);
            assert_eq!(stats.hits, 0);
            assert_eq!(stats.hit_rate(), 0.0);
            assert_eq!(client.pypi.lock().unwrap().len(), 128);
            // The same 64 URLs again: still cold, because the full
            // cache refused to store them on the first visit.
            for i in 0..64 {
                assert_eq!(
                    client
                        .get_pypi(&format!("{url}/new-{i}"), DEFAULT_BODY_LIMIT)
                        .unwrap(),
                    format!("new-{i}")
                );
            }
            let stats = client.pypi_cache_stats();
            assert_eq!(stats.requests, 128);
            assert_eq!(stats.misses, 128);
            assert_eq!(stats.refused, 128);
            assert_eq!(stats.hits, 0);
            assert_eq!(stats.hit_rate(), 0.0);
            assert_eq!(client.pypi.lock().unwrap().len(), 128);
            // The retained watch list still hits on every entry.
            for i in 0..128 {
                assert_eq!(
                    client
                        .get_pypi(&format!("{url}/{i}"), DEFAULT_BODY_LIMIT)
                        .unwrap(),
                    "old"
                );
            }
            let stats = client.pypi_cache_stats();
            assert_eq!(stats.requests, 256);
            assert_eq!(stats.hits, 128);
            assert_eq!(stats.refused, 128);
            assert_eq!(stats.hit_rate(), 0.5);
            assert_eq!(client.pypi.lock().unwrap().len(), 128);
        });

        // Replies are positional: the server answers in order
        // regardless of what the client asked, so the counters
        // alone cannot prove the client asked for the right thing.
        // Assert the request targets and conditional headers on
        // every pass: both churn passes fetch the new URLs
        // unconditionally (the full cache refused to store them,
        // so there is no validator to send), and the retained
        // pass revalidates each entry.
        assert_eq!(requests.len(), 256);
        for i in 0..64 {
            assert!(
                requests[i].starts_with(&format!("get /pkg/new-{i} ")),
                "churn pass 1 request {i}: {}",
                requests[i]
            );
            assert!(!requests[i].contains("if-"));
            assert!(
                requests[64 + i].starts_with(&format!("get /pkg/new-{i} ")),
                "churn pass 2 request {i}: {}",
                requests[64 + i]
            );
            assert!(!requests[64 + i].contains("if-"));
        }
        for i in 0..128 {
            assert!(
                requests[128 + i].starts_with(&format!("get /pkg/{i} ")),
                "retained request {i}: {}",
                requests[128 + i]
            );
            assert!(requests[128 + i].contains("if-none-match: \"old\""));
        }
    }

    #[test]
    fn pypi_cache_concurrent_same_url_requests_are_not_coalesced() {
        // Concurrent same-URL requests each fetch
        // unconditionally — there is no in-flight dedup, so a burst of
        // parallel checks for one package costs one transfer per
        // thread. The follow-up sequential check revalidates the
        // single stored entry.
        const THREADS: usize = 8;
        let requests = scripted_concurrent_gets(THREADS, |client, url| {
            let barrier = std::sync::Barrier::new(THREADS);
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(THREADS);
                for _ in 0..THREADS {
                    handles.push(scope.spawn(|| {
                        barrier.wait();
                        client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap()
                    }));
                }
                for handle in handles {
                    assert_eq!(handle.join().unwrap(), "one");
                }
            });
            let stats = client.pypi_cache_stats();
            assert_eq!(stats.requests, THREADS as u64);
            assert_eq!(stats.misses, THREADS as u64);
            assert_eq!(stats.hits, 0);
            assert_eq!(stats.retries, 0);
            assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "one");
            assert_eq!(client.pypi_cache_stats().hits, 1);
        });
        assert_eq!(requests.len(), THREADS + 1);
        assert!(requests[..THREADS].iter().all(|r| !r.contains("if-")));
        assert!(requests[THREADS].contains("if-none-match: \"a\""));
    }

    #[test]
    fn pypi_unconditional_retry_has_no_combined_deadline() {
        // One `get_pypi` call can issue two requests — a
        // conditional one, then an unconditional retry after a 412 —
        // and each leg carries its own global timeout. There is no
        // combined deadline: the retry leg gets a fresh timeout after
        // the conditional leg has already consumed most of one. The
        // proof is a success, not an error classification: each leg
        // answers after 1020ms against a 2s per-leg timeout, so the
        // second call takes ~2.04s and still succeeds — past a
        // hypothetical combined 2s deadline — because each leg gets
        // its own fresh 2s. The delays sit just past half the
        // timeout, which maximises the smaller per-leg margin
        // (~980ms each): scheduling delay only ever adds to the
        // total, so the separation past a combined deadline needs
        // far less room than the legs need against their own
        // timeouts. The earlier 400ms/200ms/250ms shape left the
        // retry leg 150ms of margin, and a scheduling pause on the
        // macOS CI runner consumed it — the leg timed out with
        // `timeout: global` even though the retry correctly carried
        // a fresh budget. The proof must stay on the real clock:
        // the deadline lives inside the ureq agent, which exposes
        // no clock injection, so a virtual-clock or fake-transport
        // version would stop pinning the real agent behaviour. The
        // timer starts immediately before the second call, so
        // listener setup and the warm-up GET cannot pad it, and no
        // error variant is read as a timeout.
        let timeout = std::time::Duration::from_secs(2);
        let requests = scripted_gets_timed(
            &[
                (
                    "200 OK\r\nETag: \"a\"\r\n\r\none",
                    std::time::Duration::ZERO,
                ),
                (
                    "412 Precondition Failed\r\n\r\n",
                    std::time::Duration::from_millis(1020),
                ),
                (
                    "200 OK\r\nETag: \"a\"\r\n\r\none",
                    std::time::Duration::from_millis(1020),
                ),
            ],
            Some(timeout),
            |client, url| {
                assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "one");
                let start = std::time::Instant::now();
                assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "one");
                assert!(start.elapsed() > timeout);
                let stats = client.pypi_cache_stats();
                assert_eq!(stats.requests, 2);
                assert_eq!(stats.retries, 1);
            },
        );
        assert_eq!(requests.len(), 3);
        assert!(requests[1].contains("if-none-match: \"a\""));
        assert!(!requests[2].contains("if-"));
    }

    #[test]
    fn incompatible_vary_304_retries() {
        // A 304 whose `Vary` lists a field this client never
        // varies on does not match the cached entry, so the
        // conditional leg retries unconditionally instead of reusing
        // the body — the `retries` counter includes this case.
        let requests = scripted_gets(
            &[
                "200 OK\r\nETag: \"a\"\r\n\r\none",
                "304 Not Modified\r\nETag: \"a\"\r\nVary: Cookie\r\n\r\n",
                "200 OK\r\nETag: \"a\"\r\n\r\none",
            ],
            |client, url| {
                assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "one");
                assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "one");
                let stats = client.pypi_cache_stats();
                assert_eq!(stats.requests, 2);
                assert_eq!(stats.hits, 0);
                assert_eq!(stats.retries, 1);
            },
        );
        assert_eq!(requests.len(), 3);
        assert!(requests[1].contains("if-none-match: \"a\""));
        assert!(!requests[2].contains("if-"));
    }

    #[test]
    fn http_error_on_conditional_leg_is_not_stale() {
        // An HTTP error on the conditional leg never counts as
        // `stale` — ureq surfaces 4xx/5xx as errors, so the call
        // fails with the mapped variant. The entry the lookup
        // removed is not restored on the error path, so the cache
        // is empty afterwards.
        let requests = scripted_gets(
            &["200 OK\r\nETag: \"a\"\r\n\r\none", "404 Not Found\r\n\r\n"],
            |client, url| {
                assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "one");
                assert!(
                    client
                        .get_pypi(url, DEFAULT_BODY_LIMIT)
                        .unwrap_err()
                        .is_not_found()
                );
                let stats = client.pypi_cache_stats();
                assert_eq!(stats.requests, 2);
                assert_eq!(stats.hits, 0);
                assert_eq!(stats.stale, 0);
                assert_eq!(stats.retries, 0);
                assert_eq!(client.pypi.lock().unwrap().len(), 0);
            },
        );
        assert_eq!(requests.len(), 2);
        assert!(requests[1].contains("if-none-match: \"a\""));
    }

    #[test]
    fn conditional_200_with_no_store_is_stale() {
        // A conditional 200 counts as `stale` once its body
        // has been read — even with `Cache-Control: no-store`, where
        // the body is served but never admitted, so the next call
        // misses again instead of revalidating. The positive count
        // sits alongside the HTTP-error zero case: a 404 on the same
        // leg counts nothing, a conditional 200 counts one.
        let requests = scripted_gets(
            &[
                "200 OK\r\nETag: \"a\"\r\n\r\none",
                "200 OK\r\nETag: \"b\"\r\nCache-Control: no-store\r\n\r\ntwo",
                "200 OK\r\nETag: \"c\"\r\n\r\nthree",
            ],
            |client, url| {
                assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "one");
                assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "two");
                let stats = client.pypi_cache_stats();
                assert_eq!(stats.requests, 2);
                assert_eq!(stats.hits, 0);
                assert_eq!(stats.stale, 1);
                assert_eq!(stats.retries, 0);
                // The no-store body was never admitted: the next call
                // fetches unconditionally instead of revalidating.
                assert_eq!(client.pypi.lock().unwrap().len(), 0);
                assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "three");
                let stats = client.pypi_cache_stats();
                assert_eq!(stats.requests, 3);
                assert_eq!(stats.misses, 2);
                assert_eq!(stats.stale, 1);
            },
        );
        assert_eq!(requests.len(), 3);
        assert!(requests[1].contains("if-none-match: \"a\""));
        assert!(!requests[2].contains("if-"));
    }

    #[test]
    fn truncated_conditional_200_body_is_not_stale() {
        // A conditional 200 whose body never arrives counts
        // nothing — the increment moved past the body read, so a
        // truncated body (fewer bytes than `Content-Length`, then
        // close) leaves `stale` at zero instead of counting a
        // replacement that never happened.
        let requests = scripted_gets(
            &[
                "200 OK\r\nETag: \"a\"\r\n\r\none",
                "200 OK\r\nETag: \"b\"\r\nContent-Length: 100\r\n\r\nshort",
            ],
            |client, url| {
                assert_eq!(client.get_pypi(url, DEFAULT_BODY_LIMIT).unwrap(), "one");
                assert!(client.get_pypi(url, DEFAULT_BODY_LIMIT).is_err());
                let stats = client.pypi_cache_stats();
                assert_eq!(stats.requests, 2);
                assert_eq!(stats.hits, 0);
                assert_eq!(stats.stale, 0);
                assert_eq!(stats.retries, 0);
            },
        );
        assert_eq!(requests.len(), 2);
        assert!(requests[1].contains("if-none-match: \"a\""));
    }

    #[test]
    fn scripted_server_waits_for_a_slow_first_request() {
        // On macOS an accepted socket inherits the listener's
        // non-blocking mode, so a server thread that reads before
        // the client writes gets WouldBlock and panics in
        // lines().unwrap() — the rust-macos flake that failed
        // incompatible_304_retries_once_without_reusing_another_package
        // and conditional_redirect_restarts_without_validators. The
        // fix restores blocking mode on accept and bounds the
        // socket's I/O; this test pins that deterministically, and
        // pins it on the production path: the server configures
        // nothing itself, the client writes only after the server
        // signals it has accepted, and the probe runs after the
        // production setup (read_request_headers) and before the
        // reply is written, so a dropped setup fails the test
        // instead of being masked by the test's own setup. No
        // sleep stands in for the ordering.
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let request = std::thread::scope(|scope| {
            let server = scope.spawn(move || {
                listener.set_nonblocking(true).unwrap();
                let mut socket = accept_with_deadline(&listener);
                // The server does not configure the socket itself:
                // the production GET path below (read_request_headers)
                // is the only setup. The probe therefore verifies the
                // mode that path established: on macOS, where an
                // accepted socket inherits non-blocking mode, a
                // dropped configure_accepted would make the probe
                // return at once instead of stalling.
                ready_tx.send(()).unwrap();
                let deadline = std::time::Instant::now() + ACCEPTED_SOCKET_TIMEOUT;
                let request =
                    read_request_headers(&socket, deadline, ACCEPTED_SOCKET_TIMEOUT)
                        .to_ascii_lowercase();
                // The write timeout is set only by configure_accepted
                // (DeadlineReader touches the read timeout alone), so
                // this pins that the production setup ran. On Linux,
                // where an accepted socket is blocking by default, the
                // probe read alone would not catch a dropped setup.
                assert_eq!(
                    socket.write_timeout().unwrap(),
                    Some(ACCEPTED_SOCKET_TIMEOUT),
                    "read_request_headers did not configure the accepted socket"
                );
                // Probe after setup, before releasing the writer: the
                // client sent the full head and nothing more, so a
                // probe read can only stall until its timeout on a
                // blocking socket. On a non-blocking socket it returns
                // at once. Probe with a short timeout so the pin stays
                // fast, then restore the configured one before writing
                // the reply.
                socket
                    .set_read_timeout(Some(std::time::Duration::from_millis(100)))
                    .unwrap();
                let mut probe = [0u8; 1];
                let probe_start = std::time::Instant::now();
                let err = socket.read(&mut probe).unwrap_err();
                // A timed-out read surfaces as WouldBlock on Unix
                // (TimedOut on Windows); either way it is the
                // stall, not a failure. What proves the socket is
                // blocking is that the read waited out the probe
                // timeout: on a non-blocking socket it returns at
                // once.
                assert!(
                    matches!(
                        err.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ),
                    "probe read failed with {err}"
                );
                assert!(
                    probe_start.elapsed() >= std::time::Duration::from_millis(50),
                    "probe read returned after {:?}: socket is non-blocking, not blocking with a timeout",
                    probe_start.elapsed()
                );
                socket
                    .set_read_timeout(Some(ACCEPTED_SOCKET_TIMEOUT))
                    .unwrap();
                write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                )
                .unwrap();
                request
            });
            let mut stream = std::net::TcpStream::connect(addr).unwrap();
            // The server has accepted; only now does the client
            // write, so the first request is ordered, not slept for.
            ready_rx.recv().unwrap();
            write!(stream, "GET /pkg HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
            // Bound the client read too, in time and in bytes:
            // the reply ends at Connection: close, but a server
            // that never replies must fail the test, not hang it.
            stream
                .set_read_timeout(Some(ACCEPTED_SOCKET_TIMEOUT))
                .unwrap();
            let mut reply = String::new();
            stream.take(64 * 1024).read_to_string(&mut reply).unwrap();
            assert!(reply.contains("ok"));
            server.join().unwrap()
        });
        assert!(request.contains("get /pkg"));
    }

    /// Drive `read_request_headers` on a socket fed by a peer thread,
    /// returning the reader thread's join result and the time the
    /// read took. The reader panics (fail-loud) when the head is
    /// oversized or the deadline passes; the test asserts on the
    /// join, so the panic is observed, not propagated — and the
    /// elapsed time pins which bound fired. The per-read inactivity
    /// cap is `cap` — the shared bound at most call sites, a short
    /// test-specific one where the pin is the inactivity mechanism
    /// itself. The feed also receives the reader's done channel:
    /// a peer that must drop only after the read finished waits
    /// on it instead of sleeping past the cap — on a slow machine
    /// the reader could otherwise still be waiting when the peer
    /// drops, and the read would fail at EOF instead of on
    /// inactivity.
    fn read_headers_from_peer(
        deadline: std::time::Duration,
        cap: std::time::Duration,
        feed: impl FnOnce(std::net::TcpStream, std::sync::mpsc::Receiver<()>) + Send + 'static,
    ) -> (std::thread::Result<String>, std::time::Duration) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (reader_done_tx, reader_done_rx) = std::sync::mpsc::channel();
        let peer = std::thread::spawn(move || {
            let stream = std::net::TcpStream::connect(addr).unwrap();
            feed(stream, reader_done_rx);
        });
        // Bounded accept: a peer that fails to connect must fail
        // the test after the missing-request guard, not hang the
        // suite on an unbounded accept.
        listener.set_nonblocking(true).unwrap();
        let socket = accept_with_deadline(&listener);
        let start = std::time::Instant::now();
        let reader =
            std::thread::spawn(move || read_request_headers(&socket, start + deadline, cap));
        let result = reader.join();
        let elapsed = start.elapsed();
        // The reader is done: release a peer waiting on its
        // shutdown before joining it, so the join cannot wait on
        // a peer that is waiting on this signal.
        let _ = reader_done_tx.send(());
        let _ = peer.join();
        (result, elapsed)
    }

    /// The panic message carried by a failed `read_headers_from_peer`
    /// join: empty when the read succeeded (the tests below all
    /// expect a failure, so an empty message fails the assertion).
    fn failed_read_message(result: &std::thread::Result<String>) -> String {
        match result {
            Ok(_) => String::new(),
            Err(payload) => payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_default(),
        }
    }

    #[test]
    fn scripted_head_cap_refuses_a_single_oversized_line() {
        // The head cap is checked before each chunk is appended,
        // on raw bytes: one header line past 64 KiB must fail
        // while it is still being read, not after the whole line
        // has been buffered — a single-line head is the case a
        // per-line cap misses entirely.
        let (result, _) = read_headers_from_peer(
            std::time::Duration::from_secs(10),
            ACCEPTED_SOCKET_TIMEOUT,
            |mut stream, _reader_done| {
                use std::io::Write;
                let mut line = b"X-Big: ".to_vec();
                line.extend(std::iter::repeat_n(b'a', 70 * 1024));
                line.extend_from_slice(b"\r\n");
                let _ = stream.write_all(&line);
            },
        );
        assert!(result.is_err());
        assert!(
            failed_read_message(&result).contains("exceeded"),
            "oversized head failed as: {}",
            failed_read_message(&result)
        );
    }

    #[test]
    fn scripted_head_total_deadline_fires_despite_a_dripping_peer() {
        // A peer that keeps sending — one line every 200 ms, well
        // inside the socket inactivity timeout — must still fail:
        // the failure is the total header deadline, not socket
        // inactivity. The deadline is short (1 s) so the pin stays
        // fast; the elapsed time proves the total deadline fired
        // (around 1 s), not the 10 s inactivity bound.
        let (result, elapsed) = read_headers_from_peer(
            std::time::Duration::from_secs(1),
            ACCEPTED_SOCKET_TIMEOUT,
            |mut stream, _reader_done| {
                use std::io::Write;
                let _ = stream.write_all(b"GET /pkg HTTP/1.1\r\n");
                for i in 0..10 {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    if stream
                        .write_all(format!("X-Drip: {i}\r\n").as_bytes())
                        .is_err()
                    {
                        break;
                    }
                }
            },
        );
        assert!(result.is_err());
        assert!(
            failed_read_message(&result).contains("deadline reached"),
            "slow-drip read failed as: {}",
            failed_read_message(&result)
        );
        assert!(
            elapsed >= std::time::Duration::from_millis(900)
                && elapsed < std::time::Duration::from_secs(5),
            "slow-drip read took {elapsed:?}, expected around the 1 s deadline"
        );
    }

    #[test]
    fn scripted_head_silent_peer_fails_on_socket_inactivity() {
        // The other side of the distinction: a peer that connects
        // and sends nothing must fail on socket inactivity, not
        // on the total deadline — the deadline here is 30 s, so a
        // failure around 1 s can only be the test-specific 1 s
        // inactivity cap `DeadlineReader` sets. The pin is the failure
        // mechanism as well as the time: a timed-out read surfaces
        // as WouldBlock on Unix (TimedOut on Windows), while a peer
        // that merely disconnects fails with the EOF panic instead
        // — so a total-deadline-only read cannot pass. The cap is
        // test-specific, so the pin stays fast instead of carrying
        // the shared 10 s bound. The peer waits for the reader to
        // fail before dropping: a sleep just past the cap races a
        // slow reader, which would see the EOF instead.
        let (result, elapsed) = read_headers_from_peer(
            std::time::Duration::from_secs(30),
            std::time::Duration::from_secs(1),
            |stream, reader_done| {
                // Synchronized shutdown: drop only after the read
                // failed, so the read cannot fail at EOF instead.
                let _ = reader_done.recv();
                drop(stream);
            },
        );
        assert!(result.is_err());
        // The mechanism, not just the timing: a socket inactivity
        // timeout surfaces as WouldBlock on Unix (TimedOut on
        // Windows). A peer that merely disconnects fails with
        // "scripted request closed before sending a complete head"
        // instead, so this assertion is what makes the test
        // discriminate inactivity from the total deadline.
        let message = failed_read_message(&result);
        assert!(
            message.contains("WouldBlock") || message.contains("TimedOut"),
            "silent read failed as: {message}"
        );
        assert!(
            elapsed >= std::time::Duration::from_millis(900)
                && elapsed < std::time::Duration::from_secs(5),
            "silent read took {elapsed:?}, expected around the 1 s inactivity cap"
        );
    }

    #[test]
    fn scripted_head_drains_the_request_body() {
        // A POST body that arrives after the head must be read
        // before the server replies: closing with unread body
        // bytes in the receive buffer resets the connection, and
        // the client can lose the scripted reply to the RST.
        // The peer sends the head alone first — the reader must
        // still be waiting — then the body, and only then may
        // the reader return.
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let socket = accept_with_deadline(&listener);
            let deadline = std::time::Instant::now() + ACCEPTED_SOCKET_TIMEOUT;
            let request = read_request_headers(&socket, deadline, ACCEPTED_SOCKET_TIMEOUT);
            done_tx.send(request).unwrap();
        });
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        write!(
            stream,
            "POST /pkg HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\n"
        )
        .unwrap();
        assert!(
            done_rx
                .recv_timeout(std::time::Duration::from_millis(200))
                .is_err(),
            "reader returned before the request body arrived"
        );
        stream.write_all(b"<x/>").unwrap();
        let request = done_rx.recv_timeout(ACCEPTED_SOCKET_TIMEOUT).unwrap();
        assert!(request.contains("POST /pkg"), "request was: {request}");
        reader.join().unwrap();
    }

    #[test]
    fn stalled_body_after_headers_is_a_timeout() {
        // A server that sends headers promising a body and then
        // stalls: the body never arrives, so the client's read
        // must time out — and the timeout must keep its Timeout
        // classification, not become Other. The client carries
        // a 2 s global timeout so the pin stays fast; the elapsed
        // time proves the timeout fired (around 2 s), not a hang.
        // The server holds the sockets 3 s after the headers, past
        // the client's timeout, then closes.
        // The two phases are proven separately, client-side, on
        // two connections: the first request calls the agent
        // directly, so Ok there — with status 200 and the
        // promised length — is what establishes the client
        // obtained the response; the second request goes through
        // the public `UreqClient::get`, so dropping its
        // body-error mapper fails this test instead of passing
        // over a direct agent call — and that request is timed
        // on its own, so the elapsed time pins the body timeout
        // on the public GET itself, not the two requests
        // combined. A server that never sends the first
        // headers fails the first assertion, not the body one;
        // the second request's headers have their own 600 ms
        // deadline, shorter than the 2 s global budget, so
        // withholding them fails the elapsed floor instead of
        // passing as a body timeout. The first request's client
        // carries no such deadline — and its headers arrive
        // deliberately late, 1 s in, past the 600 ms bound —
        // so Ok there, after waiting out the delay, shows a
        // client without the bound waits for late headers: a
        // client carrying the 600 ms bound would fail here
        // instead of establishing the response. The server thread
        // is scoped: an early assertion failure still joins it
        // instead of leaving it stalled behind — and the
        // shutdown guard drops on unwind, so the server stops
        // waiting for the second request at once instead of
        // running out its accept deadline.
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/pkg");
        std::thread::scope(|scope| {
            let (_shutdown_guard, shutdown) = ShutdownGuard::arm();
            let server = scope.spawn(move || {
                listener.set_nonblocking(true).unwrap();
                // Two connections, served in turn: the first pins
                // the response phase, the second exercises the
                // public get. Each answers headers promising 100
                // bytes and then stalls: the sockets stay open
                // through the 3 s sleep, so the body read on each
                // times out on the client's 2 s global timeout
                // instead of ending at EOF.
                let mut sockets = Vec::new();
                for connection in 0..2 {
                    let Some((mut socket, _)) = accept_until(
                        &listener,
                        std::time::Instant::now() + ACCEPTED_SOCKET_TIMEOUT,
                        &shutdown,
                    ) else {
                        // The client side failed its first
                        // assertion: stop waiting for a request
                        // that will never come instead of running
                        // out the accept deadline.
                        return;
                    };
                    // No setup of its own: the production GET path
                    // (read_request_headers) configures the socket, so a
                    // dropped setup is not masked by the test (see
                    // scripted_server_waits_for_a_slow_first_request).
                    let deadline = std::time::Instant::now() + ACCEPTED_SOCKET_TIMEOUT;
                    let _request = read_request_headers(&socket, deadline, ACCEPTED_SOCKET_TIMEOUT);
                    // The first response's headers arrive
                    // deliberately late: 1 s is past the
                    // 600 ms header deadline the stalled-body
                    // client carries, but inside the 2 s global
                    // budget — so the first direct call() below
                    // only succeeds when it is not bound by
                    // that deadline.
                    if connection == 0 {
                        std::thread::sleep(std::time::Duration::from_secs(1));
                    }
                    // The header write must succeed: a synchronous
                    // write failure (the client already gone) is a loud
                    // failure, not a silent one. It does not by itself
                    // prove the peer read the headers — a write that
                    // merely entered the kernel send buffer succeeds
                    // too — so receipt is proven client-side below, by
                    // call() returning Ok.
                    write!(
                        socket,
                        "HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n"
                    )
                    .unwrap();
                    sockets.push(socket);
                }
                std::thread::sleep(std::time::Duration::from_secs(3));
            });
            // Two clients, only one with the header bound:
            // the probe client carries only the 2 s global
            // timeout, so the first direct call() below is not
            // time-boxed by the 600 ms header deadline — it
            // proves the headers arrived even when they are
            // slow. The stalled-body
            // client carries that distinct shorter header
            // deadline on top of the same 2 s global budget:
            // the body read runs against the 2 s global, but
            // the headers must arrive within 600 ms. A server
            // that withholds the second response's headers
            // then fails at ~600 ms — below the 1.8 s floor
            // below — instead of passing as a body timeout
            // at ~2 s. The doubled scale keeps ~600ms of
            // scheduling margin on the immediate second headers
            // and ~1s on the late first headers; the earlier
            // 300ms bound left the second headers only 300ms.
            let probe_client = UreqClient {
                agent: ureq::Agent::config_builder()
                    .proxy(None)
                    .timeout_global(Some(std::time::Duration::from_secs(2)))
                    .build()
                    .into(),
                ..UreqClient::new()
            };
            let client = UreqClient {
                agent: ureq::Agent::config_builder()
                    .proxy(None)
                    .timeout_global(Some(std::time::Duration::from_secs(2)))
                    .timeout_recv_response(Some(std::time::Duration::from_millis(600)))
                    .build()
                    .into(),
                ..UreqClient::new()
            };
            // call() returns only once the response headers arrive:
            // Ok here proves the client obtained the response, so
            // the timeout below is for the body, not the headers.
            // (A server that never sends headers fails here, with
            // a timeout from call(), not below.) The probe runs
            // on the deadline-free client and is timed: its
            // headers arrive 1 s in, past the 600 ms bound
            // the stalled-body client carries — so an elapsed
            // time at or past 600 ms is what proves the delay
            // was real. Without it, fast headers would make the
            // probe's Ok prove nothing: even a bound client
            // would have succeeded.
            let probe_start = std::time::Instant::now();
            let response = probe_client
                .agent
                .get(&url)
                .header("User-Agent", USER_AGENT)
                .call()
                .expect("response headers not received");
            let probe_elapsed = probe_start.elapsed();
            assert!(
                probe_elapsed >= std::time::Duration::from_millis(600),
                "first direct call took {probe_elapsed:?}, expected at least 600 ms: the headers arrive 1 s in, so a shorter wait would mean the delay never happened"
            );
            assert_eq!(response.status(), 200);
            assert_eq!(
                response
                    .headers()
                    .get("Content-Length")
                    .and_then(|value| value.to_str().ok()),
                Some("100")
            );
            // The first response is dropped unread: its body was
            // never the point — the second request is the one that
            // exercises the public get.
            drop(response);
            // Time the public GET on its own: the elapsed time
            // below pins the body timeout on this request, not
            // the two requests combined. The header phase is NOT
            // proven by the first call() above — that proves
            // headers only for the first connection. This
            // request's header phase has its own 600 ms deadline
            // (timeout_recv_response on this client), distinct
            // from the 2 s global budget the body read runs
            // against: a server that withholds these headers
            // fails at ~600 ms, below the 1.8 s floor, while a
            // stalled body fails at ~2 s. The variant alone
            // cannot tell them apart — both map to is_timeout().
            let get_start = std::time::Instant::now();
            let err = client.get(&url).unwrap_err();
            let get_elapsed = get_start.elapsed();
            assert!(err.is_timeout(), "stalled body failed as: {err}");
            assert!(
                get_elapsed >= std::time::Duration::from_millis(1800)
                    && get_elapsed < std::time::Duration::from_secs(5),
                "public GET stalled body took {get_elapsed:?}, expected around the 2 s global timeout"
            );
            server.join().unwrap()
        });
    }

    #[test]
    fn sequence_serves_every_credentialed_get_path() {
        // `with_sequence` promises successive credentialed GET
        // bodies: Basic/Signature (get_auth), bearer (freshcrab
        // and geectl domains), credential header, and keyed
        // reads all consume the sequence; an unauthenticated
        // read does not.
        let url = "https://example.com/seq";
        let http = FakeHttpClient::new()
            .with(url, "canned")
            .with_sequence(url, &["one", "two", "three", "four", "five"]);
        assert_eq!(http.get(url).unwrap(), "canned");
        assert_eq!(
            http.get_auth(url, "u", &crate::test_support::fake_password())
                .unwrap(),
            "one"
        );
        assert_eq!(http.get_bearer(url, "tok").unwrap(), "two");
        assert_eq!(
            <FakeHttpClient as geectl::http::HttpClient>::get_with(
                &http,
                url,
                &geectl::auth::Credentials::Bearer {
                    token: "tok".into()
                },
            )
            .unwrap(),
            "three"
        );
        assert_eq!(http.get_header(url, "X-Key", "v").unwrap(), "four");
        assert_eq!(http.get_keyed(url).unwrap(), "five");
        assert_eq!(http.get_bearer(url, "tok").unwrap(), "five");
    }

    #[test]
    fn basic_auth_header_format() {
        assert_eq!(
            basic_auth_header("martin", "secret"),
            "Basic bWFydGluOnNlY3JldA=="
        );
    }

    #[test]
    fn bearer_auth_header_format() {
        assert_eq!(bearer_auth_header("tok-123"), "Bearer tok-123");
    }

    #[test]
    fn get_with_headers_truncates_to_range() {
        // A Range read models the server's 206: the canned body
        // is truncated to the requested range; a cut that lands
        // mid-character fails with the transport's strict-UTF-8
        // refusal; any other header set, or a malformed Range,
        // reads the whole body.
        let http = FakeHttpClient::new().with("https://example.com/f", "0123456789");
        let ranged = <FakeHttpClient as geectl::http::HttpClient>::get_with_headers(
            &http,
            "https://example.com/f",
            &[("Range", "bytes=0-3")],
        )
        .unwrap();
        assert_eq!(ranged, "0123");
        let whole = <FakeHttpClient as geectl::http::HttpClient>::get_with_headers(
            &http,
            "https://example.com/f",
            &[("Accept", "application/xml")],
        )
        .unwrap();
        assert_eq!(whole, "0123456789");
        let malformed = <FakeHttpClient as geectl::http::HttpClient>::get_with_headers(
            &http,
            "https://example.com/f",
            &[("Range", "bytes=5-9")],
        )
        .unwrap();
        assert_eq!(malformed, "0123456789");
        let unicode = FakeHttpClient::new().with("https://example.com/u", "héllo");
        let cut = <FakeHttpClient as geectl::http::HttpClient>::get_with_headers(
            &unicode,
            "https://example.com/u",
            &[("Range", "bytes=0-1")],
        );
        // A cut that lands mid-character fails like production's
        // strict-UTF-8 read, instead of rounding to a boundary
        // the server never sends.
        let err = cut.unwrap_err();
        assert!(err.to_string().contains("not valid UTF-8"));
    }

    #[test]
    fn fake_download_over_cap_leaves_no_file_and_uncapped_writes() {
        // The capped and uncapped fake downloads share one
        // write path: over the cap refuses with
        // `ContentTooLarge` before the file is created, so no
        // file is left; at the cap and uncapped the canned
        // body lands whole, and a pre-existing destination
        // refuses instead of being overwritten.
        use geectl::auth::Credentials;
        use geectl::error::ErrorKind;
        use geectl::http::HttpClient as GeectlHttpClient;
        let url = "https://example.com/f";
        let http = FakeHttpClient::new().with(url, "0123456789");
        let dir = crate::test_support::test_tempdir().expect("tempdir");

        let capped = dir.path().join("capped");
        let err = GeectlHttpClient::get_to_file_capped(&http, url, &Credentials::None, &capped, 9)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ContentTooLarge);
        assert!(!capped.exists(), "over-cap download left a file");

        let written =
            GeectlHttpClient::get_to_file_capped(&http, url, &Credentials::None, &capped, 10)
                .unwrap();
        assert_eq!(written, 10);
        assert_eq!(std::fs::read_to_string(&capped).unwrap(), "0123456789");

        let uncapped = dir.path().join("uncapped");
        let written =
            GeectlHttpClient::get_to_file(&http, url, &Credentials::None, &uncapped).unwrap();
        assert_eq!(written, 10);
        assert_eq!(std::fs::read_to_string(&uncapped).unwrap(), "0123456789");
        // A pre-existing destination refuses on both routes
        // with `AlreadyExists`, like the real transport, and
        // its bytes stand: the shared write path cannot drift
        // into one route overwriting or misnaming the refusal.
        for dest in [&capped, &uncapped] {
            for err in [
                GeectlHttpClient::get_to_file_capped(&http, url, &Credentials::None, dest, 10)
                    .unwrap_err(),
                GeectlHttpClient::get_to_file(&http, url, &Credentials::None, dest).unwrap_err(),
            ] {
                assert_eq!(err.kind(), ErrorKind::AlreadyExists, "{err}");
            }
            assert_eq!(std::fs::read_to_string(dest).unwrap(), "0123456789");
        }
    }

    #[test]
    fn auth_rejected_variant_displays_and_detects() {
        let err = HttpError::AuthRejected("http status: 401".to_string());
        assert!(err.is_auth_rejected());
        assert!(format!("{err}").contains("auth rejected"));
        assert!(format!("{err}").contains("401"));
        let other = HttpError::Other("http status: 500".to_string());
        assert!(!other.is_auth_rejected());
        assert_eq!(format!("{other}"), "http error: http status: 500");
    }

    #[test]
    fn fake_status_model_maps_statuses() {
        // Fake credentials for example.invalid: the value is
        // irrelevant to every assertion (the fake ignores it),
        // and a literal password trips CodeQL
        // rust/hard-coded-cryptographic-value, so it comes from
        // the environment with an empty default.
        let password = std::env::var("FRESHCRAB_FAKE_PASSWORD").unwrap_or_default();
        let http = FakeHttpClient::new()
            .with_status("https://example.invalid/ok", 200, "body")
            .with_status("https://example.invalid/rejected", 400, "bad request")
            .with_status("https://example.invalid/denied", 401, "unauthorized")
            .with_status("https://example.invalid/forbidden", 403, "forbidden")
            .with_status("https://example.invalid/missing", 404, "not found")
            .with_status("https://example.invalid/broken", 500, "boom");
        assert_eq!(
            http.get("https://example.invalid/ok").unwrap(),
            "body".to_string()
        );
        // A 401 on an unauthenticated read is a plain failure and
        // a 403 a forbidden, neither an auth rejection: there are
        // no credentials to reject.
        let denied = http.get("https://example.invalid/denied").unwrap_err();
        assert!(!denied.is_auth_rejected());
        assert!(
            !http
                .get("https://example.invalid/forbidden")
                .unwrap_err()
                .is_auth_rejected()
        );
        // A 401 on a credentialed call is an auth rejection, a
        // 403 a forbidden.
        assert!(
            http.get_auth("https://example.invalid/denied", "u", &password)
                .unwrap_err()
                .is_auth_rejected()
        );
        assert!(
            http.get_auth("https://example.invalid/forbidden", "u", &password)
                .unwrap_err()
                .is_forbidden()
        );
        assert!(
            !http
                .get_auth("https://example.invalid/forbidden", "u", &password)
                .unwrap_err()
                .is_auth_rejected()
        );
        // A 500 on a credentialed call is still a plain failure.
        assert!(
            !http
                .get_auth("https://example.invalid/broken", "u", &password)
                .unwrap_err()
                .is_auth_rejected()
        );
        let missing = http.get("https://example.invalid/missing").unwrap_err();
        assert!(!missing.is_auth_rejected());
        // A 400 is a bad request by status, on the fake as on the
        // real client — distinct from a plain failure, so a caller
        // can tell a request the server refused from one that
        // failed in transport.
        let rejected = http.get("https://example.invalid/rejected").unwrap_err();
        assert!(rejected.is_bad_request());
        assert!(!rejected.is_auth_rejected());
        assert!(!rejected.is_not_found());
        assert!(!rejected.is_rate_limited());
        // A 404 is a not-found by status, on the fake as on the real client.
        assert!(missing.is_not_found());
        let broken = http.get("https://example.invalid/broken").unwrap_err();
        assert!(!broken.is_auth_rejected());
        // No canned response at all is still a plain failure.
        assert!(
            !http
                .get("https://example.invalid/unknown")
                .unwrap_err()
                .is_auth_rejected()
        );
    }

    #[test]
    fn stalled_get_does_not_block_other_gets() {
        // A stalled GET sleeps 60 s; the stalled-set check is
        // copied out before the sleep, so a GET to another URL
        // answers while the stall is in progress instead of
        // blocking on the stalled-set lock for the full minute.
        // The handshake proves the spawned thread entered the
        // stall before the other GET is timed: without it the
        // test could pass vacuously if the thread never started.
        // The 10 s bound is far above a local fake round trip.
        use std::sync::Arc;
        use std::sync::mpsc;
        use std::time::{Duration, Instant};
        let stalled_url = "https://example.invalid/stalled";
        let other_url = "https://example.invalid/other";
        let (stall_tx, stall_rx) = mpsc::channel();
        let http = Arc::new(
            FakeHttpClient::new()
                .with_stalled(stalled_url)
                .with_stall_signal(stall_tx)
                .with(other_url, "body"),
        );
        let stalled_http = Arc::clone(&http);
        // Detached on purpose: the stalled thread sleeps 60 s
        // and the suite must not wait for it.
        let _ = std::thread::spawn(move || {
            let _ = stalled_http.get(stalled_url);
        });
        stall_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("stalled thread never entered the stall");
        let start = Instant::now();
        let body = http.get(other_url).unwrap();
        assert_eq!(body, "body".to_string());
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "other GET blocked on the stalled lock for {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn fake_bearer_get_records_url_and_maps_statuses() {
        let http = FakeHttpClient::new()
            .with_status("https://example.invalid/ok", 200, "body")
            .with_status("https://example.invalid/denied", 401, "unauthorized")
            .with_status("https://example.invalid/forbidden", 403, "forbidden")
            .with_status("https://example.invalid/missing", 404, "not found")
            .with_status("https://example.invalid/broken", 500, "boom");
        assert_eq!(
            http.get_bearer("https://example.invalid/ok", "tok-secret")
                .unwrap(),
            "body".to_string()
        );
        // The bearer call is recorded apart from plain and Basic
        // GETs, like `authed_gets` records Basic calls.
        assert_eq!(
            http.bearer_gets(),
            vec!["https://example.invalid/ok".to_string()]
        );
        assert!(http.gets().is_empty());
        assert!(http.authed_gets().is_empty());
        // A 401 on a bearer <redacted> is an auth rejection, a 403 a
        // forbidden, like on a Basic call; a 500 is a plain failure.
        assert!(
            http.get_bearer("https://example.invalid/denied", "tok-secret")
                .unwrap_err()
                .is_auth_rejected()
        );
        assert!(
            http.get_bearer("https://example.invalid/forbidden", "tok-secret")
                .unwrap_err()
                .is_forbidden()
        );
        assert!(
            !http
                .get_bearer("https://example.invalid/forbidden", "tok-secret")
                .unwrap_err()
                .is_auth_rejected()
        );
        assert!(
            !http
                .get_bearer("https://example.invalid/broken", "tok-secret")
                .unwrap_err()
                .is_auth_rejected()
        );
        // A 404 is a not-found by status, on the fake as on the real client.
        assert!(
            http.get_bearer("https://example.invalid/missing", "tok-secret")
                .unwrap_err()
                .is_not_found()
        );
        // The token never appears in an error: a missing canned
        // response and a rejection both carry only the URL and the
        // status, never the credential.
        let missing = http
            .get_bearer("https://example.invalid/unknown", "tok-secret")
            .unwrap_err();
        assert!(!missing.is_auth_rejected());
        assert!(!format!("{missing}").contains("tok-secret"));
        let denied = http
            .get_bearer("https://example.invalid/denied", "tok-secret")
            .unwrap_err();
        assert!(!format!("{denied}").contains("tok-secret"));
    }

    #[test]
    fn fake_post_status_model_maps_auth_rejection() {
        let http = FakeHttpClient::new().with_post_status(
            "https://example.invalid/create",
            401,
            "unauthorized",
        );
        let err = http
            .post(
                "https://example.invalid/create",
                "<request/>",
                Some(("u", "p")),
            )
            .unwrap_err();
        assert!(err.is_auth_rejected());
        // Without credentials a 401 on a POST is a plain failure, not
        // an auth rejection: there are no credentials to reject.
        let err = http
            .post("https://example.invalid/create", "<request/>", None)
            .unwrap_err();
        assert!(!err.is_auth_rejected());
    }

    #[test]
    fn ureq_mappers_map_404_by_status() {
        // The real client's mappers decide 404 by status, like the
        // fake's `canned`: a 404 maps to NotFound on both paths.
        let err = map_ureq_error(ureq::Error::StatusCode(404));
        assert!(err.is_not_found());
        assert!(!err.is_auth_rejected());
        let err = map_ureq_auth_error(ureq::Error::StatusCode(404));
        assert!(err.is_not_found());
        assert!(!err.is_auth_rejected());
        let err = map_ureq_auth_error(ureq::Error::StatusCode(401));
        assert!(err.is_auth_rejected());
        assert!(!err.is_not_found());
        let err = map_ureq_error(ureq::Error::StatusCode(500));
        assert!(!err.is_not_found());
        assert!(!err.is_auth_rejected());
    }

    #[test]
    fn ureq_mappers_map_429_to_the_rate_limited_variant() {
        // A 429 maps to the RateLimited variant on both paths — the
        // rate-limit check keys on the variant, never on the error
        // text — and a 429 is neither an auth rejection nor a 404.
        for err in [
            map_ureq_error(ureq::Error::StatusCode(429)),
            map_ureq_auth_error(ureq::Error::StatusCode(429)),
        ] {
            assert!(err.is_rate_limited());
            assert!(!err.is_auth_rejected());
            assert!(!err.is_not_found());
        }
        // The fake maps a canned 429 the same way, so a test that
        // cans one exercises the variant production reads.
        let http =
            FakeHttpClient::new().with_status("https://example.invalid/limited", 429, "slow down");
        let err = http.get("https://example.invalid/limited").unwrap_err();
        assert!(err.is_rate_limited());
        assert!(!err.is_auth_rejected());
        assert!(!err.is_not_found());
    }

    #[test]
    fn fake_stream_maps_400_to_the_bad_request_variant() {
        // The fake's `get_stream` mirrors `canned` (and the
        // production mappers): a canned 400 reads BadRequest, not
        // a plain failure — a caller that keys on the variant must
        // see the same variant from the stream path as from `get`.
        let http =
            FakeHttpClient::new().with_status("https://example.invalid/bad", 400, "bad request");
        // No `unwrap_err`: the streamed Ok value holds a
        // `Box<dyn Read>`, which is not `Debug`.
        let err = match http.get_stream("https://example.invalid/bad", None) {
            Ok(_) => panic!("a canned 400 must not read as a stream"),
            Err(err) => err,
        };
        assert!(err.is_bad_request());
        assert!(!err.is_not_found());
        assert!(!err.is_rate_limited());
        // And `get` on the same canned response agrees.
        let err = http.get("https://example.invalid/bad").unwrap_err();
        assert!(err.is_bad_request());
    }

    #[test]
    fn transient_typed_classification_and_webhook_403_is_forbidden() {
        // Transient is classified typed at the mapper from
        // the ureq variant / io ErrorKind — including the
        // routing/interrupted kinds a phrase list
        // missed — on every mapper; error text alone never
        // retries. A webhook 403 is Forbidden like every
        // other mapper, with the secret URL scrubbed.
        use std::io::ErrorKind;
        for kind in [
            ErrorKind::ConnectionRefused,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::NotConnected,
            ErrorKind::BrokenPipe,
            ErrorKind::Interrupted,
            ErrorKind::UnexpectedEof,
            ErrorKind::AddrNotAvailable,
            ErrorKind::NetworkDown,
            ErrorKind::NetworkUnreachable,
            ErrorKind::HostUnreachable,
        ] {
            for err in [
                map_ureq_error(ureq::Error::Io(std::io::Error::new(kind, "x"))),
                map_ureq_auth_error(ureq::Error::Io(std::io::Error::new(kind, "x"))),
                map_body_read_error(ureq::Error::Io(std::io::Error::new(kind, "x"))),
                map_ureq_webhook_error(
                    "https://discord.example/hook/SECRET-TOKEN",
                    ureq::Error::Io(std::io::Error::new(kind, "x")),
                ),
            ] {
                assert!(err.is_transient_transport(), "{kind:?} must retry: {err:?}");
                assert!(!err.to_string().contains("SECRET-TOKEN"));
            }
        }
        for err in [
            map_ureq_error(ureq::Error::HostNotFound),
            map_ureq_error(ureq::Error::ConnectionFailed),
            map_ureq_auth_error(ureq::Error::HostNotFound),
        ] {
            assert!(err.is_transient_transport(), "{err:?} must retry");
        }
        // WouldBlock/TimedOut read as a timeout, still retried
        // — bare or inside a decompression failure alike.
        for kind in [ErrorKind::WouldBlock, ErrorKind::TimedOut] {
            for err in [
                map_ureq_error(ureq::Error::Io(std::io::Error::new(kind, "x"))),
                map_ureq_error(ureq::Error::Decompress(
                    "gzip",
                    std::io::Error::new(kind, "x"),
                )),
                map_body_read_error(ureq::Error::Decompress(
                    "gzip",
                    std::io::Error::new(kind, "x"),
                )),
            ] {
                assert!(err.is_timeout() && err.is_transient_transport(), "{err:?}");
            }
        }
        // The fake's stream read maps 403 Forbidden like
        // production and the canned fake.
        let fake =
            FakeHttpClient::new().with_status("https://example.invalid/dump", 403, "forbidden");
        let err = match fake.get_stream("https://example.invalid/dump", None) {
            Ok(_) => panic!("canned 403 must not stream"),
            Err(err) => err,
        };
        assert!(err.is_forbidden(), "{err:?}");
        // Text phrases alone never classify: a status answer
        // or a parse failure carrying disconnect words is not
        // retried.
        for message in [
            "http status: 500",
            "io: Peer disconnected",
            "invalid response: connection reset",
        ] {
            assert!(
                !HttpError::Other(message.to_string()).is_transient_transport(),
                "{message} must not retry on text alone"
            );
        }
        assert!(!map_ureq_error(ureq::Error::StatusCode(500)).is_transient_transport());
        assert!(
            !map_ureq_error(ureq::Error::Io(std::io::Error::new(
                ErrorKind::InvalidData,
                "x"
            )))
            .is_transient_transport()
        );
        let err = map_ureq_webhook_error(
            "https://discord.example/hook/SECRET-TOKEN",
            ureq::Error::StatusCode(403),
        );
        assert!(err.is_forbidden(), "{err:?}");
        assert!(!err.to_string().contains("SECRET-TOKEN"));
    }

    #[test]
    fn ureq_mappers_map_timeout_to_the_timeout_variant() {
        // A ureq timeout maps to the Timeout variant on every
        // mapper — the timeout check keys on the variant, never on
        // the error text — and a timeout is neither a rate limit
        // nor an auth rejection nor a 404.
        for err in [
            map_ureq_error(ureq::Error::Timeout(ureq::Timeout::Global)),
            map_ureq_auth_error(ureq::Error::Timeout(ureq::Timeout::Global)),
            map_ureq_webhook_error(
                "https://discord.example/hook/SECRET-TOKEN",
                ureq::Error::Timeout(ureq::Timeout::Global),
            ),
        ] {
            assert!(err.is_timeout());
            assert!(!err.is_rate_limited());
            assert!(!err.is_auth_rejected());
            assert!(!err.is_not_found());
        }
        // The webhook arm scrubs the URL out of the message like
        // the other arms; the timeout text itself never carries
        // the URL, so the pin is the exact message form, not the
        // absence of the secret (which would pass vacuously).
        let webhook = map_ureq_webhook_error(
            "https://discord.example/hook/SECRET-TOKEN",
            ureq::Error::Timeout(ureq::Timeout::Global),
        );
        assert_eq!(
            webhook.to_string(),
            "http error (timed out): timeout: global"
        );
    }

    #[test]
    fn credentialed_get_maps_rate_limited_403_to_rate_limited() {
        // GitHub answers a secondary rate limit — and an exhausted
        // primary quota — with 403, not 429. A 403 that carries a
        // rate-limit signal is a throttle, never an auth rejection:
        // the poll retries it instead of aborting. The signal is
        // an `X-RateLimit-Remaining: 0` header, a corroborated
        // `Retry-After`, or a body naming the rate limit.
        scripted_gets(
            &[
                "403 Forbidden\r\nRetry-After: 60\r\n\r\n{\"message\": \"You have exceeded a secondary rate limit. Please wait a few minutes before you try again.\"}",
                "403 Forbidden\r\nX-RateLimit-Remaining: 0\r\n\r\n{\"message\": \"API rate limit exceeded for user ID 1.\"}",
                "403 Forbidden\r\n\r\n{\"message\": \"You have exceeded a secondary rate limit.\"}",
            ],
            |client, url| {
                for _ in 0..3 {
                    let err = client.get_bearer(url, "token").unwrap_err();
                    assert!(err.is_rate_limited(), "{err:?}");
                    assert!(!err.is_auth_rejected(), "{err:?}");
                }
            },
        );
    }

    #[test]
    fn credentialed_get_maps_retry_after_only_403_to_forbidden() {
        // A bare Retry-After is not a throttle signal: WAFs and
        // maintenance pages send it on plain 403s for every
        // forge, and reading it as a rate limit would downgrade
        // a loud forbidden to a quiet skip. GitHub's throttle
        // corroborates it — a rate-limit message or the
        // X-RateLimit-Remaining header family.
        scripted_gets(
            &[
                "403 Forbidden\r\nRetry-After: 60\r\n\r\n{\"message\": \"Resource not accessible by integration\"}",
                "403 Forbidden\r\nRetry-After: soon\r\nX-RateLimit-Remaining: 5\r\n\r\n{\"message\": \"Forbidden\"}",
                "403 Forbidden\r\nRetry-After: -5\r\nX-RateLimit-Remaining: 5\r\n\r\n{\"message\": \"Forbidden\"}",
            ],
            |client, url| {
                for _ in 0..3 {
                    let err = client.get_bearer(url, "token").unwrap_err();
                    assert!(err.is_forbidden(), "{err:?}");
                    assert!(!err.is_rate_limited(), "{err:?}");
                }
            },
        );
    }

    #[test]
    fn credentialed_get_maps_corroborated_retry_after_403_to_rate_limited() {
        // GitHub's secondary limit: a valid Retry-After (delay
        // seconds or an HTTP-date) alongside the rate-limit
        // header family, even when the message does not name
        // the limit and quota remains.
        scripted_gets(
            &[
                "403 Forbidden\r\nRetry-After: 60\r\nX-RateLimit-Remaining: 5\r\n\r\n{\"message\": \"Forbidden\"}",
                "403 Forbidden\r\nRetry-After: Wed, 21 Oct 2015 07:28:00 GMT\r\nX-RateLimit-Remaining: 5\r\n\r\n{\"message\": \"Forbidden\"}",
            ],
            |client, url| {
                for _ in 0..2 {
                    let err = client.get_bearer(url, "token").unwrap_err();
                    assert!(err.is_rate_limited(), "{err:?}");
                }
            },
        );
    }

    #[test]
    fn error_body_message_duplicate_keys_last_wins_in_prefix_and_strict() {
        // Duplicate top-level message keys: the strict parse
        // keeps the last, so the truncated-prefix recovery must
        // too — otherwise the same body reads as a throttle or
        // not depending on whether the cap cut it.
        assert_eq!(
            error_body_message(r#"{"message": "Forbidden", "message": "API rate limit exceeded"}"#),
            Some("API rate limit exceeded".to_string())
        );
        assert_eq!(
            error_body_message(
                r#"{"message": "Forbidden", "message": "API rate limit exceeded", "pad": ""#
            ),
            Some("API rate limit exceeded".to_string())
        );
        assert_eq!(
            error_body_message(
                r#"{"message": "API rate limit exceeded", "message": "Forbidden", "pad": ""#
            ),
            Some("Forbidden".to_string())
        );
        // An escaped spelling of the duplicate key is the same
        // key in both readings: the last value wins.
        assert_eq!(
            error_body_message(
                r#"{"message": "Forbidden", "mess\u0061ge": "API rate limit exceeded"}"#
            ),
            Some("API rate limit exceeded".to_string())
        );
        assert_eq!(
            error_body_message(
                r#"{"message": "Forbidden", "mess\u0061ge": "API rate limit exceeded", "pad": ""#
            ),
            Some("API rate limit exceeded".to_string())
        );
        assert_eq!(
            error_body_message(
                r#"{"message": "API rate limit exceeded", "mess\u0061ge": "Forbidden", "pad": ""#
            ),
            Some("Forbidden".to_string())
        );
        // A last duplicate that is not a string has no message,
        // like the strict parse.
        assert_eq!(
            error_body_message(
                r#"{"message": "API rate limit exceeded", "message": {"text": "x"}, "pad": ""#
            ),
            None
        );
    }

    #[test]
    fn fake_credentialed_403_with_rate_limit_message_is_rate_limited() {
        // The fake mirrors the real credentialed mapper: a
        // canned 403 whose message names the rate limit is a
        // throttle there too, so a source test can can the
        // GitHub shape instead of only a plain forbidden.
        let http = FakeHttpClient::new().with_status(
            "https://example.invalid/limited",
            403,
            r#"{"message": "API rate limit exceeded"}"#,
        );
        let err = http
            .get_bearer("https://example.invalid/limited", "token")
            .unwrap_err();
        assert!(err.is_rate_limited(), "{err:?}");
    }

    #[test]
    fn fake_credentialed_403_header_signal_matches_production() {
        // The fake cans response headers, so the header half
        // of the throttle signal is testable without a socket:
        // corroborated Retry-After reads rate-limited, a bare
        // Retry-After reads forbidden — production's verdicts.
        let http = FakeHttpClient::new()
            .with_status_headers(
                "https://example.invalid/throttled",
                403,
                &[("Retry-After", "60"), ("X-RateLimit-Remaining", "5")],
                r#"{"message": "Forbidden"}"#,
            )
            .with_status_headers(
                "https://example.invalid/denied",
                403,
                &[("Retry-After", "60")],
                r#"{"message": "Forbidden"}"#,
            );
        let err = http
            .get_bearer("https://example.invalid/throttled", "token")
            .unwrap_err();
        assert!(err.is_rate_limited(), "{err:?}");
        let err = http
            .get_bearer("https://example.invalid/denied", "token")
            .unwrap_err();
        assert!(err.is_forbidden(), "{err:?}");
        assert!(!err.is_rate_limited(), "{err:?}");
    }

    #[test]
    fn fake_geectl_403_rate_limit_signal_stays_auth_failure() {
        // The corroborated-403 throttle rule is freshcrab's
        // credentialed mapping, not geectl's: geectl's transport
        // reads a 403 as an auth failure (its one OBS
        // result-limit marker aside), so a canned OBS/Gitea 403
        // naming a rate limit must not leak into the geectl
        // domain as RateLimited on any verb.
        use geectl::auth::Credentials;
        use geectl::error::ErrorKind;
        use geectl::http::HttpClient as GeectlHttpClient;
        let body = r#"{"message": "API rate limit exceeded"}"#;
        let http = FakeHttpClient::new()
            .with_status_headers(
                "https://example.invalid/get",
                403,
                &[("Retry-After", "60"), ("X-RateLimit-Remaining", "5")],
                body,
            )
            .with_post_status_headers(
                "https://example.invalid/post",
                403,
                &[("Retry-After", "60"), ("X-RateLimit-Remaining", "5")],
                body,
            )
            .with_put_status("https://example.invalid/put", 403, body)
            .with_delete_status("https://example.invalid/delete", 403, body);
        let creds = Credentials::Basic {
            username: "u".to_string(),
            password: crate::test_support::fake_password().into(),
        };
        for err in [
            GeectlHttpClient::get_with(&http, "https://example.invalid/get", &creds).unwrap_err(),
            GeectlHttpClient::post(&http, "https://example.invalid/post", "{}", &creds)
                .unwrap_err(),
            GeectlHttpClient::put(&http, "https://example.invalid/put", "{}", &creds).unwrap_err(),
            GeectlHttpClient::delete(&http, "https://example.invalid/delete", &creds).unwrap_err(),
        ] {
            assert_eq!(err.kind(), ErrorKind::AuthFailed, "{err:?}");
        }
        // The same canned POST through freshcrab's own client
        // keeps the corroborated-throttle reading.
        let err = HttpClient::post(
            &http,
            "https://example.invalid/post",
            "{}",
            Some(("u", &crate::test_support::fake_password())),
        )
        .unwrap_err();
        assert!(err.is_rate_limited(), "{err:?}");
    }

    #[test]
    fn non_utf8_first_duplicate_header_decides_the_rate_limit_signal() {
        // First occurrence decides, like HeaderMap::get: a
        // non-UTF8 first X-RateLimit-Remaining is still the
        // occurrence that decides, so a valid duplicate behind
        // it must not manufacture a throttle signal. Same for a
        // non-UTF8 first Retry-After corroborated by a numeric
        // remaining.
        let response = |headers: &[(&str, &[u8])]| {
            let mut builder = ureq::http::Response::builder().status(403);
            for (name, value) in headers {
                builder =
                    builder.header(*name, ureq::http::HeaderValue::from_bytes(value).unwrap());
            }
            builder
                .body(ureq::Body::builder().data(r#"{"message":"Forbidden"}"#))
                .unwrap()
        };
        let mut resp = response(&[
            ("x-ratelimit-remaining", b"\xff"),
            ("x-ratelimit-remaining", b"0"),
        ]);
        assert!(!response_is_rate_limited(&mut resp));
        let mut resp = response(&[
            ("retry-after", b"\xff"),
            ("retry-after", b"60"),
            ("x-ratelimit-remaining", b"5"),
        ]);
        assert!(!response_is_rate_limited(&mut resp));
        // A valid first occurrence still signals, duplicate or not.
        let mut resp = response(&[
            ("x-ratelimit-remaining", b"0"),
            ("x-ratelimit-remaining", b"\xff"),
        ]);
        assert!(response_is_rate_limited(&mut resp));
    }

    #[test]
    fn fake_recanning_a_url_clears_stale_response_headers() {
        // Re-canning a URL replaces the whole canned answer:
        // headers from the earlier can must not leak into the
        // new one, or a test that re-cans a plain 403 still
        // reads the old throttle signal.
        let http = FakeHttpClient::new()
            .with_status_headers(
                "https://example.invalid/get",
                403,
                &[("Retry-After", "60"), ("X-RateLimit-Remaining", "5")],
                r#"{"message":"Forbidden"}"#,
            )
            .with_status(
                "https://example.invalid/get",
                403,
                r#"{"message":"Forbidden"}"#,
            )
            .with_post_status_headers(
                "https://example.invalid/post",
                403,
                &[("Retry-After", "60"), ("X-RateLimit-Remaining", "5")],
                r#"{"message":"Forbidden"}"#,
            )
            .with_post_status(
                "https://example.invalid/post",
                403,
                r#"{"message":"Forbidden"}"#,
            );
        let err = http
            .get_bearer("https://example.invalid/get", "token")
            .unwrap_err();
        assert!(err.is_forbidden(), "{err:?}");
        let err = HttpClient::post(
            &http,
            "https://example.invalid/post",
            "{}",
            Some(("u", &crate::test_support::fake_password())),
        )
        .unwrap_err();
        assert!(err.is_forbidden(), "{err:?}");
    }

    #[test]
    fn body_read_error_mapper_keeps_timeout() {
        // The body-read mapper preserves the Timeout variant a
        // stalled body produces (ureq::Error::Timeout), and a raw
        // io timeout kind too; anything else is a plain failure.
        assert!(map_body_read_error(ureq::Error::Timeout(ureq::Timeout::Global)).is_timeout());
        for kind in [std::io::ErrorKind::TimedOut, std::io::ErrorKind::WouldBlock] {
            assert!(
                map_body_read_error(ureq::Error::Io(std::io::Error::new(kind, "stalled")))
                    .is_timeout(),
                "io {kind:?} should map to Timeout"
            );
        }
        assert!(
            !map_body_read_error(ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof"
            )))
            .is_timeout()
        );
        assert!(!map_body_read_error(ureq::Error::StatusCode(500)).is_timeout());
    }

    #[test]
    fn error_body_message_ignores_nested_message_in_valid_json() {
        // A well-formed body with no top-level string message has
        // no message to recover: a nested message must never
        // stand in for the error's own message — and neither must
        // a top-level message that is not a string.
        assert_eq!(
            error_body_message(r#"{"error": {"message": "API rate limit exceeded"}}"#),
            None
        );
        assert_eq!(
            error_body_message(r#"{"message": {"text": "API rate limit exceeded"}}"#),
            None
        );
        assert_eq!(
            error_body_message(r#"{"message": "API rate limit exceeded"}"#),
            Some("API rate limit exceeded".to_string())
        );
    }

    #[test]
    fn error_body_message_decodes_unicode_escape_in_truncated_message() {
        // The message names the limit, but the space inside the
        // phrase is a JSON Unicode escape for the space, and the cap
        // cut the body short, so the strict parse fails and the
        // message is recovered out of the prefix: the recovery
        // must decode the escape, or the phrase never appears
        // and the throttle is missed.
        assert_eq!(
            error_body_message(r#"{"message": "API rate\u0020limit exceeded.", "pad": ""#),
            Some("API rate limit exceeded.".to_string())
        );
        // A cut escape stays literal: the partial content is the
        // message as far as it arrived, and a cut escape never
        // invents the character it names.
        assert_eq!(
            error_body_message(r#"{"message": "API rate\u00"#),
            Some(r#"API rate\u00"#.to_string())
        );
        // A surrogate pair decodes to the one character, a lone
        // high surrogate to the replacement character, and a
        // high surrogate followed by a non-low escape to the
        // replacement character plus the decoded escape — never
        // to half a character.
        assert_eq!(
            error_body_message(r#"{"message": "A\uD83D\uDE00B", "pad": ""#),
            Some("A\u{1F600}B".to_string())
        );
        assert_eq!(
            error_body_message(r#"{"message": "A\uD83DB", "pad": ""#),
            Some("A\u{FFFD}B".to_string())
        );
        assert_eq!(
            error_body_message(r#"{"message": "A\uD83D\u0041B", "pad": ""#),
            Some("A\u{FFFD}AB".to_string())
        );
        // A cut low half stays literal too: the pair never
        // completes, so no character is invented for it.
        assert_eq!(
            error_body_message(r#"{"message": "x\uD83D\uDE", "pad": ""#),
            Some(r#"x\uD83D\uDE"#.to_string())
        );
    }

    #[test]
    fn credentialed_get_maps_plain_403_to_forbidden() {
        // A 403 with no rate-limit signal is a forbidden, not an
        // auth rejection: the credentials are fine, the permission
        // is what the integration lacks. The body text never
        // reaches the error: the message is the fixed status.
        scripted_gets(
            &["403 Forbidden\r\n\r\n{\"message\": \"Resource not accessible by integration\"}"],
            |client, url| {
                let err = client.get_bearer(url, "token").unwrap_err();
                assert!(err.is_forbidden(), "{err:?}");
                assert!(!err.is_auth_rejected(), "{err:?}");
                assert!(!err.is_rate_limited(), "{err:?}");
                assert!(!err.to_string().contains("Resource not accessible"));
            },
        );
    }

    #[test]
    fn credentialed_get_maps_403_with_rate_limit_only_in_help_text_to_forbidden() {
        // A 403 whose body names the rate limit only in
        // incidental help text — outside the error message —
        // is a permission denial, not a throttle: global
        // stopping is reserved for confirmed throttling.
        scripted_gets(
            &[
                "403 Forbidden\r\n\r\n{\"message\": \"Forbidden\", \"detail\": \"see the rate limit documentation for details\"}",
            ],
            |client, url| {
                let err = client.get_bearer(url, "token").unwrap_err();
                assert!(err.is_forbidden(), "{err:?}");
                assert!(!err.is_auth_rejected(), "{err:?}");
                assert!(!err.is_rate_limited(), "{err:?}");
            },
        );
    }

    #[test]
    fn credentialed_get_auth_maps_rate_limited_403_to_rate_limited() {
        // The Basic-auth path shares the credentialed mapper with
        // the bearer path: a 403 that carries a rate-limit signal
        // is a throttle there too, not an auth rejection.
        scripted_gets(
            &[
                "403 Forbidden\r\nRetry-After: 60\r\n\r\n{\"message\": \"You have exceeded a secondary rate limit.\"}",
            ],
            |client, url| {
                let password = std::env::var("FRESHCRAB_FAKE_PASSWORD").unwrap_or_default();
                let err = client.get_auth(url, "user", &password).unwrap_err();
                assert!(err.is_rate_limited(), "{err:?}");
                assert!(!err.is_auth_rejected(), "{err:?}");
            },
        );
    }

    #[test]
    fn credentialed_post_maps_rate_limited_403_to_rate_limited() {
        // The credentialed POST path shares the credentialed
        // mapper too: a 403 that carries a rate-limit signal is a
        // throttle, not an auth rejection. The capture server
        // drains the body (by Content-Length) so the send
        // completes before the reply is written.
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                if stream.read(&mut byte).unwrap() == 0 {
                    break;
                }
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&head).into_owned();
            let len = text
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .and_then(|v| v.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            let mut body = vec![0u8; len];
            stream.read_exact(&mut body).unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nRetry-After: 60\r\nX-RateLimit-Remaining: 5\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
            stream.flush().unwrap();
        });
        let client = UreqClient::new();
        let err = client
            .post(
                &format!("http://{addr}/post"),
                "<request/>",
                Some(("user", "pass")),
            )
            .unwrap_err();
        server.join().unwrap();
        assert!(err.is_rate_limited(), "{err:?}");
        assert!(!err.is_auth_rejected(), "{err:?}");
    }

    #[test]
    fn rate_limited_403_with_message_past_old_cap_is_a_throttle() {
        // The message names the limit, but only after 10 KiB of
        // padding: an 8 KiB cap would cut the body before the
        // message and miss the throttle. The message is inside
        // the cap, so the 403 reads as a throttle.
        let body = format!(
            "{{\"pad\": \"{}\", \"message\": \"API rate limit exceeded.\"}}",
            "x".repeat(10_000)
        );
        let reply = format!("403 Forbidden\r\n\r\n{body}");
        scripted_gets(&[reply.as_str()], |client, url| {
            let err = client.get_bearer(url, "token").unwrap_err();
            assert!(err.is_rate_limited(), "{err:?}");
            assert!(!err.is_auth_rejected(), "{err:?}");
        });
    }

    #[test]
    fn rate_limited_403_with_truncated_body_is_a_throttle() {
        // The body is cut by the cap with no closing brace, so
        // the strict parse fails — but the message arrived whole
        // in the prefix, and it names the limit, so the 403
        // still reads as a throttle.
        let body = format!(
            "{{\"message\": \"API rate limit exceeded.\", \"pad\": \"{}",
            "x".repeat(70_000)
        );
        let reply = format!("403 Forbidden\r\n\r\n{body}");
        scripted_gets(&[reply.as_str()], |client, url| {
            let err = client.get_bearer(url, "token").unwrap_err();
            assert!(err.is_rate_limited(), "{err:?}");
            assert!(!err.is_auth_rejected(), "{err:?}");
        });
    }

    #[test]
    fn truncated_body_without_rate_limit_message_is_not_a_throttle() {
        // Truncation alone is not a throttle: the message that
        // arrived names a plain denial, so the 403 reads as an
        // auth rejection.
        let body = format!(
            "{{\"message\": \"Forbidden\", \"pad\": \"{}",
            "x".repeat(70_000)
        );
        let reply = format!("403 Forbidden\r\n\r\n{body}");
        scripted_gets(&[reply.as_str()], |client, url| {
            let err = client.get_bearer(url, "token").unwrap_err();
            assert!(err.is_forbidden(), "{err:?}");
            assert!(!err.is_auth_rejected(), "{err:?}");
            assert!(!err.is_rate_limited(), "{err:?}");
        });
    }

    #[test]
    fn truncated_body_with_rate_limit_only_in_detail_is_not_a_throttle() {
        // The rate-limit phrase in incidental help text is not
        // the error's own message — even when the body is cut
        // by the cap, the fallback reads only the message value.
        let body = format!(
            "{{\"message\": \"Forbidden\", \"detail\": \"see the rate limit documentation for details\", \"pad\": \"{}",
            "x".repeat(70_000)
        );
        let reply = format!("403 Forbidden\r\n\r\n{body}");
        scripted_gets(&[reply.as_str()], |client, url| {
            let err = client.get_bearer(url, "token").unwrap_err();
            assert!(err.is_forbidden(), "{err:?}");
            assert!(!err.is_auth_rejected(), "{err:?}");
            assert!(!err.is_rate_limited(), "{err:?}");
        });
    }

    #[test]
    fn truncated_message_cut_before_rate_limit_is_not_a_throttle() {
        // The message itself is cut by the cap before the phrase
        // arrives: a partial message that never names the limit
        // is not a throttle — the check fails closed.
        let body = format!("{{\"message\": \"API rate li{}", "x".repeat(70_000));
        let reply = format!("403 Forbidden\r\n\r\n{body}");
        scripted_gets(&[reply.as_str()], |client, url| {
            let err = client.get_bearer(url, "token").unwrap_err();
            assert!(err.is_forbidden(), "{err:?}");
            assert!(!err.is_auth_rejected(), "{err:?}");
            assert!(!err.is_rate_limited(), "{err:?}");
        });
    }

    #[test]
    fn credentialed_get_maps_403_with_rate_limit_only_in_nested_message_to_forbidden() {
        // The rate-limit phrase lives only in a nested message,
        // not in the error's own top-level message: the 403 is a
        // permission denial, not a throttle.
        scripted_gets(
            &[
                "403 Forbidden\r\n\r\n{\"error\": {\"message\": \"API rate limit exceeded for user ID 1.\"}}",
            ],
            |client, url| {
                let err = client.get_bearer(url, "token").unwrap_err();
                assert!(err.is_forbidden(), "{err:?}");
                assert!(!err.is_auth_rejected(), "{err:?}");
                assert!(!err.is_rate_limited(), "{err:?}");
            },
        );
    }

    #[test]
    fn truncated_body_with_rate_limit_only_in_nested_message_is_not_a_throttle() {
        // The body is cut by the cap and its first message key is
        // nested: only a top-level message is ever recovered from
        // a cut prefix, so the 403 reads as a permission denial.
        let body = format!(
            "{{\"error\": {{\"message\": \"API rate limit exceeded.\"}}, \"pad\": \"{}",
            "x".repeat(70_000)
        );
        let reply = format!("403 Forbidden\r\n\r\n{body}");
        scripted_gets(&[reply.as_str()], |client, url| {
            let err = client.get_bearer(url, "token").unwrap_err();
            assert!(err.is_forbidden(), "{err:?}");
            assert!(!err.is_auth_rejected(), "{err:?}");
            assert!(!err.is_rate_limited(), "{err:?}");
        });
    }

    #[test]
    fn truncated_body_with_top_level_message_after_nested_object_is_a_throttle() {
        // The cut prefix carries a nested object first, then the
        // error's own top-level message naming the limit: the
        // recovery reads the top-level message, not the nested
        // object, so the 403 still reads as a throttle.
        let body = format!(
            "{{\"error\": {{\"code\": 403}}, \"message\": \"API rate limit exceeded.\", \"pad\": \"{}",
            "x".repeat(70_000)
        );
        let reply = format!("403 Forbidden\r\n\r\n{body}");
        scripted_gets(&[reply.as_str()], |client, url| {
            let err = client.get_bearer(url, "token").unwrap_err();
            assert!(err.is_rate_limited(), "{err:?}");
            assert!(!err.is_auth_rejected(), "{err:?}");
        });
    }

    #[test]
    fn rate_limited_403_with_utf8_split_at_cap_is_a_throttle() {
        // The pad is multi-byte characters, and the cap cuts the
        // body in the middle of one: the message arrived whole
        // before the split, so the 403 still reads as a throttle
        // instead of losing the whole prefix to the cut character.
        let body = format!(
            "{{\"message\": \"API rate limit exceeded.\", \"pad\": \"{}",
            "\u{20ac}".repeat(30_000)
        );
        let reply = format!("403 Forbidden\r\n\r\n{body}");
        scripted_gets(&[reply.as_str()], |client, url| {
            let err = client.get_bearer(url, "token").unwrap_err();
            assert!(err.is_rate_limited(), "{err:?}");
            assert!(!err.is_auth_rejected(), "{err:?}");
        });
    }

    #[test]
    fn rate_limited_403_with_truncated_body_and_unicode_escape_is_a_throttle() {
        // The message names the limit, but the space inside the
        // phrase is a JSON Unicode escape for the space: the body is
        // cut by the cap, so the strict parse fails and the
        // message is recovered out of the prefix — the recovery
        // must decode the escape, or the phrase never appears
        // and the throttle is missed.
        let body = format!(
            r#"{{"message": "API rate\u0020limit exceeded.", "pad": "{}"#,
            "x".repeat(70_000)
        );
        let reply = format!("403 Forbidden\r\n\r\n{body}");
        scripted_gets(&[reply.as_str()], |client, url| {
            let err = client.get_bearer(url, "token").unwrap_err();
            assert!(err.is_rate_limited(), "{err:?}");
            assert!(!err.is_auth_rejected(), "{err:?}");
        });
    }

    #[test]
    fn rate_limited_403_with_unicode_escape_in_message_is_a_throttle() {
        // The whole body arrives, so the strict parse reads the
        // message: serde decodes the escape, so the phrase
        // appears and the 403 reads as a throttle.
        scripted_gets(
            &["403 Forbidden\r\n\r\n{\"message\": \"API rate\u{5c}u0020limit exceeded.\"}"],
            |client, url| {
                let err = client.get_bearer(url, "token").unwrap_err();
                assert!(err.is_rate_limited(), "{err:?}");
                assert!(!err.is_auth_rejected(), "{err:?}");
            },
        );
    }

    #[test]
    fn credentialed_get_maps_401_to_auth_rejected() {
        // A 401 is an auth rejection however it is worded: the
        // rate-limit signal does not apply to it.
        scripted_gets(
            &["401 Unauthorized\r\n\r\n{\"message\": \"Bad credentials\"}"],
            |client, url| {
                let err = client.get_bearer(url, "token").unwrap_err();
                assert!(err.is_auth_rejected(), "{err:?}");
                assert!(!err.is_rate_limited(), "{err:?}");
            },
        );
    }

    #[test]
    fn post_json_malformed_url_does_not_surface_the_url() {
        // A webhook URL carries its secret in the path, and ureq's
        // `BadUri` display is `bad uri: {url}` — the whole URL. A
        // misconfigured value must not leak the credential into
        // the send-failure message.
        let client = UreqClient::new();
        // A path-only value parses as a valid http::Uri, then
        // ureq's `ensure_valid_url` fails with `BadUri`, whose
        // display is the whole URL — the webhook secret included.
        let url = "/hook/SECRET-TOKEN";
        let err = client.post_json(url, "{}").unwrap_err();
        let msg = err.to_string();
        assert!(
            !msg.contains("SECRET-TOKEN"),
            "malformed webhook URL leaked into the error: {msg}"
        );
        assert!(
            !msg.contains(url),
            "malformed webhook URL leaked into the error: {msg}"
        );
    }

    #[test]
    fn ureq_post_json_sends_json_content_type() {
        // The webhook send must carry `Content-Type:
        // application/json`: the fake records the `post_json`
        // path but no headers, so only the real client on the
        // wire can pin the header. A loopback capture server
        // records the request headers; a regression to the XML
        // `post` path (or a dropped header) fails here, not at
        // the webhook.
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        // The server thread is scoped: an early assertion failure
        // still joins it instead of leaving it behind on the
        // listener.
        let headers = std::thread::scope(|scope| {
            let server = scope.spawn(move || {
                listener.set_nonblocking(true).unwrap();
                let mut stream = accept_with_deadline(&listener);
                // Bound the capture read like the scripted server:
                // a peer that stalls mid-headers must time out, not
                // block the join forever — and the deadline bounds
                // the whole read, not just each call, so a
                // slow-dripping peer cannot stretch it either.
                configure_accepted(&stream, ACCEPTED_SOCKET_TIMEOUT);
                let mut reader = DeadlineReader {
                    inner: &stream,
                    deadline: std::time::Instant::now() + ACCEPTED_SOCKET_TIMEOUT,
                    cap: ACCEPTED_SOCKET_TIMEOUT,
                };
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                loop {
                    if reader.read(&mut byte).unwrap() == 0 {
                        break;
                    }
                    head.push(byte[0]);
                    assert!(
                        head.len() <= CAPTURE_MAX_BYTES,
                        "capture head exceeded {CAPTURE_MAX_BYTES} bytes"
                    );
                    if head.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&head).into_owned();
                // Drain the body so the send completes.
                let len = text
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                assert!(
                    len <= CAPTURE_MAX_BYTES,
                    "capture body Content-Length {len} exceeds {CAPTURE_MAX_BYTES} bytes"
                );
                let mut body = vec![0u8; len];
                reader.read_exact(&mut body).unwrap();
                tx.send(text).unwrap();
                // Best-effort: the client may have gone away (same as
                // the scripted helpers' reply writes).
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{}",
                );
                let _ = stream.flush();
            });
            let client = UreqClient::new();
            let body = client
                .post_json(&format!("http://{addr}/hook"), "{}")
                .unwrap();
            assert_eq!(body, "{}");
            // The join is bounded: the accept carries the
            // missing-request deadline, and every later I/O on the
            // server thread carries a finite timeout (the
            // DeadlineReader for the head/body reads, the write
            // timeout for the reply), so the thread always terminates
            // and the join returns.
            server.join().unwrap();
            rx.recv().unwrap()
        });
        let content_type = headers.lines().find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-type:")
                .map(|v| v.trim().to_string())
        });
        assert_eq!(content_type.as_deref(), Some("application/json"));
    }

    #[test]
    fn webhook_error_mapper_bad_uri_is_a_fixed_message() {
        // `BadUri` is matched directly, never scrubbed by replace:
        // a normalized or encoded spelling of the URL cannot slip
        // through, and the message carries no URL at all.
        let err = map_ureq_webhook_error(
            "https://discord.example/hook/SECRET-TOKEN",
            ureq::Error::BadUri("https://discord.example/hook/SECRET-TOKEN".to_string()),
        );
        assert_eq!(err.to_string(), "http error: bad webhook uri");
    }

    #[test]
    fn credentialed_defaults_refuse_instead_of_downgrading() {
        // A double without an auth model must not serve a
        // credentialed read anonymously.
        let client = DefaultCappedHttpClient::new("body".to_string());
        assert!(client.get("https://api.example/x").is_ok());
        // The shared fake-password helper supplies the credential
        // value: no literal password at a credential sink.
        let password = crate::test_support::fake_password();
        let err = client
            .get_auth("https://api.example/x", "user", &password)
            .unwrap_err();
        assert!(err.to_string().contains("not supported"), "{err}");
        assert!(!err.to_string().contains(&password));
        let err = client
            .get_bearer("https://api.example/x", &password)
            .unwrap_err();
        assert!(err.to_string().contains("not supported"), "{err}");
        assert!(!err.to_string().contains(&password));
        // A keyed read downgraded to `get` hides a rejected
        // key as a plain failure; a JSON post downgraded to
        // `post` sends the XML content type. Both refuse.
        let err = client
            .get_keyed("https://api.example/x?api_key=SECRET")
            .unwrap_err();
        assert!(
            err.to_string().contains("keyed reads are not supported"),
            "{err}"
        );
        assert!(!err.to_string().contains("SECRET"));
        let err = client
            .post_json("https://api.example/hook/SECRET", "{}")
            .unwrap_err();
        assert!(
            err.to_string().contains("json posts are not supported"),
            "{err}"
        );
        assert!(!err.to_string().contains("SECRET"));
    }

    #[test]
    fn shared_classifier_bad_uri_is_a_fixed_message() {
        // Every mapper through the shared classifier (plain,
        // credentialed, body-read) gets the fixed message: the
        // URL in a BadUri display can carry a credential.
        let secret = "https://user:SECRET@api.example/path";
        for err in [
            map_ureq_error(ureq::Error::BadUri(secret.to_string())),
            map_ureq_auth_error(ureq::Error::BadUri(secret.to_string())),
            map_body_read_error(ureq::Error::BadUri(secret.to_string())),
        ] {
            assert_eq!(err.to_string(), "http error: bad uri");
            assert!(!err.to_string().contains("SECRET"));
        }
    }

    #[test]
    fn webhook_error_mapper_scrubs_url_and_guards_empty() {
        // Any other error has the configured URL scrubbed out of
        // its text; an empty URL has nothing to scrub, and the
        // message must pass through uncorrupted.
        let err = map_ureq_webhook_error(
            "https://discord.example/hook/SECRET-TOKEN",
            ureq::Error::StatusCode(500),
        );
        assert!(!err.to_string().contains("SECRET-TOKEN"));
        let err = map_ureq_webhook_error("", ureq::Error::StatusCode(500));
        assert_eq!(err.to_string(), "http error: http status: 500");
        assert_eq!(
            scrub_webhook_url("", "http status: 500"),
            "http status: 500"
        );
    }
    #[test]
    fn webhook_error_mapper_429_is_rate_limited() {
        // A 429 is a rate limit on the webhook path too, like on
        // the other mappers: the fake cans a 429 to RateLimited
        // on every path, so a webhook 429 test must read the same
        // variant production reads. The text is scrubbed like any
        // other error, so the URL never lands in it.
        let err = map_ureq_webhook_error(
            "https://discord.example/hook/SECRET-TOKEN",
            ureq::Error::StatusCode(429),
        );
        assert!(err.is_rate_limited());
        assert!(!err.to_string().contains("SECRET-TOKEN"));
        assert_eq!(
            err.to_string(),
            "http error (rate limited): http status: 429"
        );
    }

    #[test]
    fn geectl_impl_maps_errors_to_geectl_kinds() {
        // The geectl HttpClient impl over the fake: a 401 on a
        // credentialed call is an auth failure, a 404 is a not-found
        // (geectl's devel lookup reads it as "no devel project"), and
        // the unused methods fail with a clear message.
        use geectl::auth::Credentials;
        use geectl::error::ErrorKind;
        use geectl::http::HttpClient as GeectlHttpClient;
        let http = FakeHttpClient::new()
            .with_status("https://example.invalid/ok", 200, "body")
            .with_status("https://example.invalid/denied", 401, "unauthorized")
            .with_status("https://example.invalid/missing", 404, "not found");
        assert_eq!(
            GeectlHttpClient::get(&http, "https://example.invalid/ok").unwrap(),
            "body"
        );
        let err = GeectlHttpClient::get_with(
            &http,
            "https://example.invalid/denied",
            &Credentials::Basic {
                username: "u".to_string(),
                password: "p".into(),
            },
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        let err = GeectlHttpClient::get_with(
            &http,
            "https://example.invalid/missing",
            &Credentials::None,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(GeectlHttpClient::post_json(&http, "https://example.invalid/x", "{}").is_err());
        assert!(
            GeectlHttpClient::put(
                &http,
                "https://example.invalid/x",
                "<x/>",
                &Credentials::None
            )
            .is_err()
        );
        assert!(
            GeectlHttpClient::delete(&http, "https://example.invalid/x", &Credentials::None)
                .is_err()
        );
    }

    #[test]
    fn geectl_impl_get_bytes_uses_credentials_for_auth_mapping() {
        // The byte path carries the credentials through, like
        // `get_with`: a canned 401 on a credentialed call is an
        // auth failure, and the same 401 without credentials is a
        // network error — a plain `get` underneath would map both
        // to the network error, diverging from production on the
        // `.changes` path.
        use geectl::auth::Credentials;
        use geectl::error::ErrorKind;
        use geectl::http::HttpClient as GeectlHttpClient;
        let http = FakeHttpClient::new()
            .with_status("https://example.invalid/ok", 200, "body")
            .with_status("https://example.invalid/denied", 401, "unauthorized");
        let creds = Credentials::Basic {
            username: "u".to_string(),
            password: "p".into(),
        };
        assert_eq!(
            GeectlHttpClient::get_bytes(&http, "https://example.invalid/ok", &creds).unwrap(),
            b"body".to_vec()
        );
        let err = GeectlHttpClient::get_bytes(&http, "https://example.invalid/denied", &creds)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        let err = GeectlHttpClient::get_bytes(
            &http,
            "https://example.invalid/denied",
            &Credentials::None,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
    }

    #[test]
    fn fake_bearer_required_serves_only_the_required_token() {
        // `with_bearer` serves only the required token, on every
        // GET path: a wrong Bearer token, Basic credentials, and
        // no credentials all read a 401. The geectl `get_with`
        // and `get_bytes` Bearer arms route to the bearer path,
        // and an SSH key is refused before any request records.
        use geectl::auth::Credentials;
        use geectl::error::ErrorKind;
        use geectl::http::HttpClient as GeectlHttpClient;
        let url = "https://example.invalid/index";
        let http = FakeHttpClient::new().with_bearer(url, "instance-token", "body");
        assert_eq!(http.get_bearer(url, "instance-token").unwrap(), "body");
        assert!(matches!(
            http.get_bearer(url, "other-token"),
            Err(HttpError::AuthRejected(_))
        ));
        assert!(matches!(
            http.get_auth(url, "u", &crate::test_support::fake_password()),
            Err(HttpError::AuthRejected(_))
        ));
        assert_eq!(
            GeectlHttpClient::get_with(
                &http,
                url,
                &Credentials::Basic {
                    username: "u".to_string(),
                    password: crate::test_support::fake_password().into(),
                },
            )
            .unwrap_err()
            .kind(),
            ErrorKind::AuthFailed
        );
        assert!(matches!(
            http.get_keyed(url),
            Err(HttpError::AuthRejected(_))
        ));
        assert!(matches!(
            http.get_stream(url, None),
            Err(HttpError::Other(_))
        ));
        assert!(matches!(
            <FakeHttpClient as HttpClient>::get(&http, url),
            Err(HttpError::Other(_))
        ));
        let bearer = |token: &str| Credentials::Bearer {
            token: token.into(),
        };
        assert_eq!(
            GeectlHttpClient::get_with(&http, url, &bearer("instance-token")).unwrap(),
            "body"
        );
        assert_eq!(
            GeectlHttpClient::get_with(&http, url, &bearer("other-token"))
                .unwrap_err()
                .kind(),
            ErrorKind::AuthFailed
        );
        assert!(GeectlHttpClient::get_with(&http, url, &Credentials::None).is_err());
        assert_eq!(
            GeectlHttpClient::get_bytes(&http, url, &bearer("instance-token")).unwrap(),
            b"body".to_vec()
        );
        assert_eq!(
            GeectlHttpClient::get_bytes(&http, url, &bearer("other-token"))
                .unwrap_err()
                .kind(),
            ErrorKind::AuthFailed
        );
        let ssh = Credentials::SshKey {
            path: "id_ed25519".into(),
        };
        assert_eq!(
            GeectlHttpClient::get_with(&http, url, &ssh)
                .unwrap_err()
                .kind(),
            ErrorKind::MissingCredentials
        );
        assert_eq!(http.bearer_gets(), vec![url.to_string(); 6]);
    }

    #[test]
    fn geectl_impl_post_put_delete_map_bearer_as_credentialed() {
        // Bearer authenticates like Basic on the mutation paths:
        // a canned 401 is an auth failure, the same 401 without
        // credentials is a network error, and an SSH key is
        // refused before the request records.
        use geectl::auth::Credentials;
        use geectl::error::ErrorKind;
        use geectl::http::HttpClient as GeectlHttpClient;
        let url = "https://example.invalid/x";
        let http = FakeHttpClient::new()
            .with_post_status(url, 401, "unauthorized")
            .with_put_status(url, 401, "unauthorized")
            .with_delete_status(url, 401, "unauthorized");
        let bearer = Credentials::Bearer {
            token: "instance-token".into(),
        };
        assert_eq!(
            GeectlHttpClient::post(&http, url, "<x/>", &bearer)
                .unwrap_err()
                .kind(),
            ErrorKind::AuthFailed
        );
        assert_eq!(
            GeectlHttpClient::post(&http, url, "<x/>", &Credentials::None)
                .unwrap_err()
                .kind(),
            ErrorKind::NetworkError
        );
        assert_eq!(http.posted_auth(), vec![true, false]);
        assert_eq!(
            GeectlHttpClient::put(&http, url, "<x/>", &bearer)
                .unwrap_err()
                .kind(),
            ErrorKind::AuthFailed
        );
        assert_eq!(
            GeectlHttpClient::put(&http, url, "<x/>", &Credentials::None)
                .unwrap_err()
                .kind(),
            ErrorKind::NetworkError
        );
        assert_eq!(
            GeectlHttpClient::delete(&http, url, &bearer)
                .unwrap_err()
                .kind(),
            ErrorKind::AuthFailed
        );
        assert_eq!(
            GeectlHttpClient::delete(&http, url, &Credentials::None)
                .unwrap_err()
                .kind(),
            ErrorKind::NetworkError
        );
        let ssh = Credentials::SshKey {
            path: "id_ed25519".into(),
        };
        for kind in [
            GeectlHttpClient::post(&http, url, "<x/>", &ssh)
                .unwrap_err()
                .kind(),
            GeectlHttpClient::put(&http, url, "<x/>", &ssh)
                .unwrap_err()
                .kind(),
            GeectlHttpClient::delete(&http, url, &ssh)
                .unwrap_err()
                .kind(),
        ] {
            assert_eq!(kind, ErrorKind::MissingCredentials);
        }
        assert_eq!(http.posted().len(), 2);
        assert_eq!(http.puts().len(), 2);
        assert_eq!(http.deletes().len(), 2);
    }

    #[test]
    fn geectl_impl_signature_authenticates_like_basic() {
        // Signature credentials (username + SSH key) authenticate
        // HTTP: the fake records an authed get and maps a canned
        // 401 to an auth failure on reads and mutations alike,
        // never the bare-SSH-key refusal.
        use geectl::auth::{Credentials, SignatureKey};
        use geectl::error::ErrorKind;
        use geectl::http::HttpClient as GeectlHttpClient;
        let url = "https://example.invalid/x";
        let signature = Credentials::Signature {
            username: "alice".to_string(),
            key: SignatureKey::File("id_ed25519".into()),
        };
        let http = FakeHttpClient::new().with_status(url, 200, "body");
        assert_eq!(
            GeectlHttpClient::get_with(&http, url, &signature).unwrap(),
            "body"
        );
        assert_eq!(http.authed_gets(), vec![url.to_string()]);
        let http = FakeHttpClient::new().with_post_status(url, 401, "unauthorized");
        assert_eq!(
            GeectlHttpClient::post(&http, url, "<x/>", &signature)
                .unwrap_err()
                .kind(),
            ErrorKind::AuthFailed
        );
        assert_eq!(http.posted_auth(), vec![true]);
    }
}
