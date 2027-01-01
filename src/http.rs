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

/// Whether a credential may be presented to `url`: https
/// anywhere, http only to a loopback host. The presenting
/// seam judges it, so no caller can aim a token at a
/// plaintext or downgraded endpoint by configuration.
fn credential_url_allowed(url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    if parsed.scheme() == "https" {
        return parsed.host_str().is_some();
    }
    if parsed.scheme() != "http" {
        return false;
    }
    match parsed.host() {
        Some(url::Host::Domain(host)) => {
            // Bare localhost only: a localhost subdomain is
            // not proof of loopback on every resolver.
            host.trim_end_matches('.').eq_ignore_ascii_case("localhost")
        }
        Some(url::Host::Ipv4(addr)) => addr.is_loopback(),
        Some(url::Host::Ipv6(addr)) => addr.is_loopback(),
        None => false,
    }
}

fn refuse_credential_url(url: &str) -> Result<(), HttpError> {
    if credential_url_allowed(url) {
        Ok(())
    } else {
        Err(HttpError::Other(
            "refusing to present a credential to a non-https, non-loopback URL".to_string(),
        ))
    }
}

/// Judge one redirect target. `Err(())` refuses it;
/// `Ok(None)` follows it with the caller's agent (the very
/// origin the caller named, or a literal address, neither
/// of which needs a name lookup); `Ok(Some(addrs))`
/// follows it only through the judged addresses, pinned
/// into that hop's resolver so the connection cannot
/// re-resolve the name into a different, unjudged answer.
///
/// A target is refused when it names a special-use or
/// single-label host, a literal address the shared
/// public-IP judge (`worker_egress::is_public_ip`) does
/// not call public, or a name whose DNS answer is empty,
/// unresolvable within the bound, or carries any
/// non-public address: the whole answer is judged, not
/// the first address. An unauthenticated public read must
/// never be re-aimed inside the network by a redirect.
fn judge_redirect_target(
    initial: &str,
    target: &url::Url,
) -> Result<Option<Vec<std::net::SocketAddr>>, ()> {
    judge_redirect_target_with(initial, target, &resolve_bounded)
}

/// The judge's resolution bound: the agent's global
/// timeout, so a name under a dropping authoritative
/// server stalls a hop no longer than any other request.
const REDIRECT_RESOLVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

fn resolve_bounded(host: &str, port: u16) -> std::io::Result<Vec<std::net::IpAddr>> {
    use std::net::ToSocketAddrs;
    let host = host.to_string();
    // The shared bounded resolver: its process-wide thread
    // cap covers abandoned lookups, so a hung resolver
    // churned by redirect hops cannot grow threads without
    // bound. On timeout the target is refused.
    crate::bounded_net::resolve_bounded(
        "redirect target",
        std::time::Instant::now() + REDIRECT_RESOLVE_TIMEOUT,
        &std::sync::atomic::AtomicBool::new(false),
        move || {
            (host.as_str(), port)
                .to_socket_addrs()
                .map(|addrs| addrs.map(|addr| addr.ip()).collect())
        },
    )
}

fn judge_redirect_target_with(
    initial: &str,
    target: &url::Url,
    resolve: &dyn Fn(&str, u16) -> std::io::Result<Vec<std::net::IpAddr>>,
) -> Result<Option<Vec<std::net::SocketAddr>>, ()> {
    // Same origin only: host alone would let a downgrade or
    // a different port re-aim at another service on the host.
    if let Ok(initial) = url::Url::parse(initial) {
        let downgrade = initial.scheme() == "https" && target.scheme() != "https";
        if initial.host_str() == target.host_str()
            && initial.port_or_known_default() == target.port_or_known_default()
            && !downgrade
        {
            return Ok(None);
        }
    }
    match target.host() {
        Some(url::Host::Domain(host)) => {
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            // A single label is a search-domain or cluster
            // service name, never a public host.
            if !host.contains('.') || crate::worker_egress::special_use_name(&host) {
                return Err(());
            }
            let port = target.port_or_known_default().ok_or(())?;
            let addrs = resolve(&host, port).map_err(|_| ())?;
            if addrs.is_empty()
                || addrs
                    .iter()
                    .any(|addr| !crate::worker_egress::is_public_ip(*addr))
            {
                return Err(());
            }
            Ok(Some(
                addrs
                    .into_iter()
                    .map(|addr| std::net::SocketAddr::new(addr, port))
                    .collect(),
            ))
        }
        Some(url::Host::Ipv4(addr)) => {
            if crate::worker_egress::is_public_ip(std::net::IpAddr::V4(addr)) {
                Ok(None)
            } else {
                Err(())
            }
        }
        Some(url::Host::Ipv6(addr)) => {
            if crate::worker_egress::is_public_ip(std::net::IpAddr::V6(addr)) {
                Ok(None)
            } else {
                Err(())
            }
        }
        None => Err(()),
    }
}

/// A resolver that answers one judged redirect host with
/// exactly the addresses the judge approved, so the hop
/// connects to a judged address while the URL still names
/// the host for TLS and the Host header. Any other host
/// (a proxy's, say) resolves normally.
#[derive(Debug)]
struct PinnedResolver {
    host: String,
    addrs: Vec<std::net::SocketAddr>,
}

impl ureq::unversioned::resolver::Resolver for PinnedResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let named = uri
            .authority()
            .map(|authority| authority.host().trim_end_matches('.'));
        if named.is_some_and(|host| host.eq_ignore_ascii_case(&self.host)) {
            let mut result = self.empty();
            for addr in self.addrs.iter().take(16) {
                result.push(*addr);
            }
            return Ok(result);
        }
        ureq::unversioned::resolver::DefaultResolver::default().resolve(uri, config, timeout)
    }
}

/// Whether a configured proxy would resolve `target`
/// itself, so the judged-address pin cannot bind the hop:
/// a proxy that does not resolve locally, or an http(s)
/// proxy forwarding a plain-http target in absolute form
/// (which the proxy always resolves, whatever the local
/// resolution setting). A `NO_PROXY` target connects
/// directly and stays pinned. An unparsable target URI
/// cannot prove a `NO_PROXY` exemption and fails closed.
fn proxy_resolves_target(proxy: &ureq::Proxy, target: &url::Url) -> bool {
    let uri = target.to_string().parse::<ureq::http::Uri>().ok();
    if uri.as_ref().is_some_and(|uri| proxy.is_no_proxy(uri)) {
        return false;
    }
    let forwarded = matches!(
        proxy.protocol(),
        ureq::ProxyProtocol::Http | ureq::ProxyProtocol::Https
    ) && !proxy.force_tunnel()
        && target.scheme() == "http";
    forwarded || !proxy.resolve_target()
}

/// Follow one unauthenticated GET-shaped request manually,
/// judging every redirect target before following it:
/// ureq's internal following would re-aim a public read at
/// a private address with no judgement. At most five hops,
/// http/https only, a refused target is an error.
fn get_following_redirects(
    agent: &ureq::Agent,
    url: &str,
    range_from: Option<u64>,
    stream_timeouts: Option<(std::time::Duration, std::time::Duration)>,
) -> Result<(ureq::http::Response<ureq::Body>, bool), HttpError> {
    let mut current = url.to_string();
    let mut redirected = false;
    // The agent for a hop whose target name was judged:
    // its resolver is pinned to the judged addresses.
    let mut pinned_agent: Option<ureq::Agent> = None;
    // One deadline for the whole transfer: each hop gets
    // only the time remaining, never a fresh global budget.
    let stream_deadline = stream_timeouts.map(|(global, _)| std::time::Instant::now() + global);
    for _ in 0..=5 {
        let hop_agent = pinned_agent.as_ref().unwrap_or(agent);
        let mut request = hop_agent.get(&current).header("User-Agent", USER_AGENT);
        if let Some(from) = range_from {
            request = request.header("Range", format!("bytes={from}-"));
        }
        let mut config = request
            .config()
            .max_redirects(0)
            .http_status_as_error(false);
        if let Some((_, per_read)) = stream_timeouts {
            let remaining = stream_deadline
                .and_then(|deadline| deadline.checked_duration_since(std::time::Instant::now()))
                .filter(|remaining| !remaining.is_zero())
                .ok_or_else(|| {
                    HttpError::Timeout("stream transfer budget exhausted".to_string())
                })?;
            config = config
                .timeout_global(Some(remaining))
                .timeout_per_read(Some(per_read));
        }
        let response = config.build().call().map_err(map_ureq_error)?;
        if !response.status().is_redirection() {
            return Ok((response, redirected));
        }
        let Some(location) = response
            .headers()
            .get("location")
            .and_then(|value| value.to_str().ok())
        else {
            return Ok((response, redirected));
        };
        let base = url::Url::parse(&current)
            .map_err(|e| HttpError::Other(format!("unparsable request URL: {e}")))?;
        let target = base
            .join(location)
            .map_err(|e| HttpError::Other(format!("unparsable redirect target: {e}")))?;
        if !matches!(target.scheme(), "http" | "https") {
            return Err(HttpError::Other(
                "refusing redirect to a private or non-http target".to_string(),
            ));
        }
        match judge_redirect_target(url, &target) {
            Ok(Some(addrs)) => {
                // A proxy that resolves the target itself
                // would connect to an unjudged answer: the
                // pin binds only a locally resolving hop.
                // Refuse rather than bypass a configured
                // proxy or follow unjudged.
                if agent
                    .config()
                    .proxy()
                    .is_some_and(|proxy| proxy_resolves_target(proxy, &target))
                {
                    return Err(HttpError::Other(
                        "refusing redirect: a configured proxy would resolve the target unjudged"
                            .to_string(),
                    ));
                }
                let host = target
                    .host_str()
                    .unwrap_or_default()
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                pinned_agent = Some(ureq::Agent::with_parts(
                    agent.config().clone(),
                    ureq::unversioned::transport::DefaultConnector::default(),
                    PinnedResolver { host, addrs },
                ));
            }
            Ok(None) => pinned_agent = None,
            Err(()) => {
                return Err(HttpError::Other(
                    "refusing redirect to a private or non-http target".to_string(),
                ));
            }
        }
        redirected = true;
        current = target.to_string();
    }
    Err(HttpError::Other("too many redirects".to_string()))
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
        // Redirects judged like every unauthenticated read:
        // a public PyPI URL must not re-aim inside.
        let unconditional = || get_following_redirects(&self.agent, url, None, None);
        let cached = self.pypi.lock().unwrap().remove(url);
        // A conditional 2xx replaces the cached body, but only once
        // that body has been read — counting at the match arm below
        // would also count a 200 whose body never arrives.
        let mut stale_pending = false;
        let (mut response, redirected) = if let Some(entry) = cached {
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
                    (r, false)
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
            && !redirected
            && body.len() <= 128 * 1024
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
        let (resp, _) = get_following_redirects(&self.agent, url, None, None)?;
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
        let (resp, _) = get_following_redirects(&self.agent, url, None, None)?;
        public_body(resp, Some(max_bytes))
    }

    fn get_keyed(&self, url: &str) -> Result<String, HttpError> {
        refuse_credential_url(url)?;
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
        // Streams carry their own timeouts, not the agent's 30 s
        // global deadline: a multi-GB dump transfer runs far past
        // it, so this request replaces it with the stream transfer
        // budget, and each transport read is bounded by the stall
        // cap — a slow progressing body completes, a stalled one
        // fails as a timeout instead of hanging the sweep.
        // Redirects are followed manually so a public dump URL
        // cannot be re-aimed at a private address.
        let (mut response, _) = get_following_redirects(
            &self.agent,
            url,
            range_from,
            Some((self.stream_transfer_budget, self.stream_stall_cap)),
        )?;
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
        refuse_credential_url(url)?;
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
        refuse_credential_url(url)?;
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
        refuse_credential_url(url)?;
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
            refuse_credential_url(url)?;
            let resp = req
                .config()
                .max_redirects(0)
                .http_status_as_error(false)
                .build()
                .send(body)
                .map_err(map_ureq_auth_error)?;
            return credentialed_body(resp);
        }
        // Unauthenticated POSTs do not follow redirects:
        // following one could re-aim the send at a private
        // address, and no caller relies on a POST redirect.
        let resp = req
            .config()
            .max_redirects(0)
            .http_status_as_error(false)
            .build()
            .send(body)
            .map_err(map_ureq_error)?;
        public_body(resp, None)
    }

    fn post_json(&self, url: &str, body: &str) -> Result<String, HttpError> {
        refuse_credential_url(url)?;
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
        refuse_credential_url(url)?;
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
    /// (url, body) pairs of body-carrying DELETE requests, in
    /// order: the staging workflow names the requests it
    /// removes in the body, so tests assert on it.
    deleted_bodies: Mutex<Vec<(String, String)>>,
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

    /// Add a canned byte response for `url`: the dump download
    /// and geectl's byte/file reads serve bytes, and a zstd or
    /// RPM fixture is not valid UTF-8, so it cannot be canned
    /// with `with` / `with_status`.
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

    /// The body-carrying DELETE requests made through this
    /// client, as (url, body) pairs, in order.
    pub fn deleted_bodies(&self) -> Vec<(String, String)> {
        self.deleted_bodies.lock().unwrap().clone()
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

    /// Serve one canned byte body for geectl's byte/file
    /// reads with `get_with`'s fidelity whole: the stall
    /// fixture, the recorded read, the bearer/header
    /// requirements, sequenced bodies, and the canned
    /// status mapping through `http_to_geectl` (429 reads
    /// rate-limited with its status, 400 a network error
    /// with its status, a credentialed 401/403 an auth
    /// failure with its status). No byte body falls back
    /// to the canned text body, the shape the `.changes`
    /// byte reads already rely on.
    fn canned_bytes_geectl(
        &self,
        url: &str,
        credentials: &geectl::auth::Credentials,
    ) -> Result<Vec<u8>, geectl::error::GeectlError> {
        let Some((status, body)) = self.bytes_responses.get(url) else {
            return <Self as geectl::http::HttpClient>::get_with(self, url, credentials)
                .map(|body| body.into_bytes());
        };
        let credentialed = geectl_credentialed(credentials)?;
        self.stall_if_stalled(url);
        let presented = match credentials {
            geectl::auth::Credentials::Bearer { token } => {
                self.bearer_gets.lock().unwrap().push(url.to_string());
                Some(token.expose())
            }
            geectl::auth::Credentials::None => {
                self.gets.lock().unwrap().push(url.to_string());
                None
            }
            _ => {
                self.authed_gets.lock().unwrap().push(url.to_string());
                None
            }
        };
        self.check_header_required(url, None)
            .map_err(|e| crate::error::http_to_geectl(&e))?;
        self.check_bearer_required(url, presented, credentialed)
            .map_err(|e| crate::error::http_to_geectl(&e))?;
        if credentialed && let Some(sequenced) = self.sequenced_body(url) {
            return Ok(sequenced.into_bytes());
        }
        match canned_status_error(*status, url, credentialed, false, &[], "") {
            None => Ok(body.clone()),
            Some(error) => Err(crate::error::http_to_geectl(&error)),
        }
    }

    /// Write one canned byte body to `path` exclusively,
    /// refusing past `max_bytes` with `over_cap` before the
    /// file is created: the shared write path of geectl's
    /// capped and mirror downloads (the caller names the
    /// kind each transport raises over the cap).
    fn canned_bytes_to_file(
        &self,
        url: &str,
        credentials: &geectl::auth::Credentials,
        path: &std::path::Path,
        max_bytes: u64,
        over_cap: geectl::error::ErrorKind,
    ) -> Result<u64, geectl::error::GeectlError> {
        let body = self.canned_bytes_geectl(url, credentials)?;
        if body.len() as u64 > max_bytes {
            return Err(geectl::error::GeectlError::new(
                over_cap,
                format!("response body exceeds the {max_bytes}-byte cap"),
            ));
        }
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| {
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
    let canned_headers: &[(String, String)] = headers
        .and_then(|headers| headers.get(url))
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    match canned_status_error(*status, url, auth, freshcrab_403_rule, canned_headers, body) {
        None => Ok(body.clone()),
        Some(error) => Err(error),
    }
}

/// The canned status mapping, shared by the text and
/// byte canned reads so the two cannot drift: `None`
/// for a 2xx body, else the error production reads for
/// the status under the presenting path.
#[cfg(any(test, feature = "test-support"))]
fn canned_status_error(
    status: u16,
    url: &str,
    auth: bool,
    freshcrab_403_rule: bool,
    headers: &[(String, String)],
    body: &str,
) -> Option<HttpError> {
    match status {
        200..=299 => None,
        400 => Some(HttpError::BadRequest(format!(
            "http status: {status} for {url}"
        ))),
        401 if auth => Some(HttpError::AuthRejected(format!(
            "http status: {status} for {url}"
        ))),
        403 => {
            // The 403 mapping is production's, either path: a
            // corroborated throttle signal (headers or the
            // error message) reads rate-limited, a bare
            // Retry-After or a plain denial reads forbidden.
            if freshcrab_403_rule
                && forbidden_403_is_rate_limited(
                    headers
                        .iter()
                        .map(|(name, value)| (name.as_str(), Some(value.as_str()))),
                    body,
                )
            {
                Some(HttpError::RateLimited(format!(
                    "http status: {status} (rate limited) for {url}"
                )))
            } else {
                Some(HttpError::Forbidden(format!(
                    "http status: {status} for {url}"
                )))
            }
        }
        404 => Some(HttpError::NotFound(format!(
            "http status: {status} for {url}"
        ))),
        429 => Some(HttpError::RateLimited(format!(
            "http status: {status} for {url}"
        ))),
        _ => Some(HttpError::Other(format!("http status: {status} for {url}"))),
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
        refuse_credential_url(url)?;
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
        refuse_credential_url(url)?;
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
        refuse_credential_url(url)?;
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
        refuse_credential_url(url)?;
        let _ = (username, password);
        self.get_authed_canned(url, true)
    }

    fn get_bearer(&self, url: &str, token: &str) -> Result<String, HttpError> {
        refuse_credential_url(url)?;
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
        refuse_credential_url(url)?;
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
        if auth.is_some() {
            refuse_credential_url(url)?;
        }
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
        self.canned_bytes_geectl(url, credentials)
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
        let body = self.canned_bytes_geectl(url, credentials)?;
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
        // delegates here with `u64::MAX`): a canned body over
        // the cap refuses with `ContentTooLarge` before the
        // file is created, like a declared length over the cap
        // in the real transport, so an oversized response
        // leaves no file; at or under the cap the body is
        // created exclusively like the real transport, so a
        // pre-existing destination refuses instead of being
        // overwritten.
        self.canned_bytes_to_file(
            url,
            credentials,
            path,
            max_bytes,
            geectl::error::ErrorKind::ContentTooLarge,
        )
    }

    fn get_to_file_mirror(
        &self,
        url: &str,
        credentials: &geectl::auth::Credentials,
        path: &std::path::Path,
        max_bytes: u64,
    ) -> Result<u64, geectl::error::GeectlError> {
        // The mirror download (target repodata and RPM
        // headers) rides the same canned write path; over
        // the cap it refuses `ServerError`, the kind the
        // real mirror transport raises there.
        self.canned_bytes_to_file(
            url,
            credentials,
            path,
            max_bytes,
            geectl::error::ErrorKind::ServerError,
        )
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

    fn delete_xml_with_body(
        &self,
        url: &str,
        body: &str,
        credentials: &geectl::auth::Credentials,
    ) -> Result<String, geectl::error::GeectlError> {
        // The staging workflow's body-carrying DELETE:
        // recorded with its body and served the canned
        // DELETE response under the credentialed mapping,
        // like `delete`.
        let credentialed = geectl_credentialed(credentials)?;
        self.deletes.lock().unwrap().push(url.to_string());
        self.deleted_bodies
            .lock()
            .unwrap()
            .push((url.to_string(), body.to_string()));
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
mod tests;
