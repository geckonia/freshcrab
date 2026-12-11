//! HTTP client abstraction.
//!
//! All network access goes through the [`HttpClient`] trait so the unit
//! tests can inject a fake that returns canned responses instead of
//! hitting the live network. The real implementation uses ureq (a small
//! synchronous HTTP client). Every request identifies itself with a
//! User-Agent that links to the project repository, as Repology requires
//! for bulk clients.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Mutex;

pub const USER_AGENT: &str = "freshcrab/0.1 (https://github.com/scarabeusiv/freshcrab)";

/// Error from an HTTP request.
///
/// A 401/403 on a credentialed call (bad or rotated credentials) is
/// a distinct variant: the caller can tell an auth rejection apart
/// from a 500 or a transport failure, so credential rotation fails
/// the run loudly instead of yielding per-package skips. A 401/403
/// on an unauthenticated read is [`HttpError::Other`] — a proxy 401 on
/// a public read leaves the run going. A 404 is a distinct variant too
/// ([`HttpError::NotFound`]): the status, not the error text, decides
/// it, so a mapping matches a missing resource only by its status.
/// A 429 is a distinct variant as well ([`HttpError::RateLimited`]):
/// rate-limit detection keys on the variant, never on the error
/// text, so a reworded message cannot silently break it. Any other
/// failure is [`HttpError::Other`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    /// The server rejected the credentials (HTTP 401/403). Carries
    /// the underlying error text (e.g. `http status: 401`).
    AuthRejected(String),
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
    /// Any other HTTP or transport failure (other statuses, timeouts,
    /// DNS, unreadable bodies). Carries the underlying error text.
    Other(String),
}

impl HttpError {
    /// True when the server rejected the credentials (401/403).
    pub fn is_auth_rejected(&self) -> bool {
        matches!(self, HttpError::AuthRejected(_))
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
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpError::AuthRejected(msg) => write!(f, "http error (auth rejected): {msg}"),
            HttpError::BadRequest(msg) => write!(f, "http error (bad request): {msg}"),
            HttpError::NotFound(msg) => write!(f, "http error (not found): {msg}"),
            HttpError::RateLimited(msg) => write!(f, "http error (rate limited): {msg}"),
            HttpError::Other(msg) => write!(f, "http error: {msg}"),
        }
    }
}

impl std::error::Error for HttpError {}

/// Map a ureq error to [`HttpError`] for an unauthenticated read:
/// every failure is a plain failure, 401/403 included. A 429 is
/// still its own variant: the status decides it here, so a caller
/// that keys on the variant never reads the error text.
fn map_ureq_error(e: ureq::Error) -> HttpError {
    match e {
        ureq::Error::StatusCode(400) => HttpError::BadRequest(e.to_string()),
        ureq::Error::StatusCode(404) => HttpError::NotFound(e.to_string()),
        ureq::Error::StatusCode(429) => HttpError::RateLimited(e.to_string()),
        other => HttpError::Other(other.to_string()),
    }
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
/// is the only identifier a send failure gets. A 429 is a rate
/// limit, like on the other mappers: the status decides it, and
/// the text is scrubbed like any other error.
fn map_ureq_webhook_error(url: &str, e: ureq::Error) -> HttpError {
    let text = e.to_string();
    match e {
        ureq::Error::BadUri(_) => HttpError::Other("bad webhook uri".to_string()),
        ureq::Error::StatusCode(400) => HttpError::BadRequest(scrub_webhook_url(url, &text)),
        ureq::Error::StatusCode(404) => HttpError::NotFound(scrub_webhook_url(url, &text)),
        ureq::Error::StatusCode(429) => HttpError::RateLimited(scrub_webhook_url(url, &text)),
        _ => HttpError::Other(scrub_webhook_url(url, &text)),
    }
}

/// Map a ureq error to [`HttpError`] for a credentialed call
/// (`get_auth`, `post` with credentials): 401/403 is an auth rejection, 429
/// is a rate limit, everything else is a plain failure. ureq reports
/// non-2xx statuses as `Error::StatusCode` (its `http_status_as_error`
/// default is on), so the status is available here without inspecting
/// a response — and the rate-limit check keys on that status, never
/// on the error text.
fn map_ureq_auth_error(e: ureq::Error) -> HttpError {
    match e {
        ureq::Error::StatusCode(400) => HttpError::BadRequest(e.to_string()),
        ureq::Error::StatusCode(401) | ureq::Error::StatusCode(403) => {
            HttpError::AuthRejected(e.to_string())
        }
        ureq::Error::StatusCode(404) => HttpError::NotFound(e.to_string()),
        ureq::Error::StatusCode(429) => HttpError::RateLimited(e.to_string()),
        other => HttpError::Other(other.to_string()),
    }
}

/// The value for an HTTP `Authorization: Basic ...` header. Uses the
/// `base64` crate (a direct dependency).
pub fn basic_auth_header(username: &str, password: &str) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    format!(
        "Basic {}",
        STANDARD.encode(format!("{username}:{password}"))
    )
}

/// The value for an HTTP `Authorization: Bearer ...` header.
pub fn bearer_auth_header(token: &str) -> String {
    format!("Bearer {token}")
}

/// A synchronous HTTP client. Returns response bodies as strings.
///
/// `get` is the unauthenticated read (collectors, the OBS public API).
/// The authenticated calls are for the OBS API endpoints that 401
/// without credentials: `get_auth` (the open-submit-request search) and
/// `post` (filing a submit request). `get_bearer` is the token-authenticated
/// read for the forge APIs that take a bearer token. Credentials are passed
/// per call and live outside the client, so collector requests stay
/// unauthenticated.
pub trait HttpClient {
    fn get(&self, url: &str) -> Result<String, HttpError>;

    /// A GET with HTTP Basic auth. The default implementation ignores
    /// the credentials and calls `get` (for fakes without an auth model);
    /// real clients apply the `Authorization` header.
    fn get_auth(&self, url: &str, username: &str, password: &str) -> Result<String, HttpError> {
        let _ = (username, password);
        self.get(url)
    }

    /// A GET with a bearer token (`Authorization: Bearer <token>`).
    /// The default implementation ignores the token and calls `get`
    /// (for fakes without an auth model); real clients apply the
    /// `Authorization` header. The token is never logged and never
    /// appears in an error.
    fn get_bearer(&self, url: &str, token: &str) -> Result<String, HttpError> {
        let _ = token;
        self.get(url)
    }

    /// A POST with a body. `auth` is an optional (username, password)
    /// for HTTP Basic auth; None sends no `Authorization` header.
    /// Returns the response body as a string.
    fn post(&self, url: &str, body: &str, auth: Option<(&str, &str)>) -> Result<String, HttpError>;

    /// A POST with a JSON body (no auth). The default implementation
    /// delegates to `post` (fakes record it like any POST); the real
    /// client sends `Content-Type: application/json` — `post` sends
    /// `application/xml` for the OBS filing path, which webhooks
    /// reject.
    fn post_json(&self, url: &str, body: &str) -> Result<String, HttpError> {
        self.post(url, body, None)
    }
}

/// The real client, backed by ureq. Holds one agent (built once, with a
/// 30s global timeout) so connections are reused across requests.
pub struct UreqClient {
    agent: ureq::Agent,
}

impl UreqClient {
    pub fn new() -> Self {
        UreqClient {
            agent: ureq::Agent::config_builder()
                .timeout_global(Some(std::time::Duration::from_secs(30)))
                .build()
                .into(),
        }
    }
}

impl Default for UreqClient {
    fn default() -> Self {
        UreqClient::new()
    }
}

impl HttpClient for UreqClient {
    fn get(&self, url: &str) -> Result<String, HttpError> {
        let mut resp = self
            .agent
            .get(url)
            .header("User-Agent", USER_AGENT)
            .call()
            .map_err(map_ureq_error)?;
        resp.body_mut()
            .read_to_string()
            .map_err(|e| HttpError::Other(e.to_string()))
    }

    fn get_auth(&self, url: &str, username: &str, password: &str) -> Result<String, HttpError> {
        let mut resp = self
            .agent
            .get(url)
            .header("User-Agent", USER_AGENT)
            .header("Authorization", basic_auth_header(username, password))
            .call()
            .map_err(map_ureq_auth_error)?;
        resp.body_mut()
            .read_to_string()
            .map_err(|e| HttpError::Other(e.to_string()))
    }

    fn get_bearer(&self, url: &str, token: &str) -> Result<String, HttpError> {
        let mut resp = self
            .agent
            .get(url)
            .header("User-Agent", USER_AGENT)
            .header("Authorization", bearer_auth_header(token))
            .call()
            .map_err(map_ureq_auth_error)?;
        resp.body_mut()
            .read_to_string()
            .map_err(|e| HttpError::Other(e.to_string()))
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
        // credentials a 401/403 is a plain failure (the same split as
        // `get` vs `get_auth`).
        let map_err = if auth.is_some() {
            map_ureq_auth_error
        } else {
            map_ureq_error
        };
        let mut resp = req.send(body).map_err(map_err)?;
        resp.body_mut()
            .read_to_string()
            .map_err(|e| HttpError::Other(e.to_string()))
    }

    fn post_json(&self, url: &str, body: &str) -> Result<String, HttpError> {
        let mut resp = self
            .agent
            .post(url)
            .header("User-Agent", USER_AGENT)
            .header("Content-Type", "application/json")
            .send(body)
            .map_err(|e| map_ureq_webhook_error(url, e))?;
        resp.body_mut()
            .read_to_string()
            .map_err(|e| HttpError::Other(e.to_string()))
    }
}

/// A fake client for tests: maps URLs to canned (status, body)
/// responses, and records the POSTs made (url + body) so tests can
/// assert on them. `with` / `with_post` mean a 200; `with_status` /
/// `with_post_status` can any status, so 401/403 (auth rejection),
/// 404, 429 and 500 are representable instead of only bodies.
/// JSON POSTs are recorded separately (`posted_json`), so tests can
/// assert a send took the `post_json` path (`Content-Type:
/// application/json` on the real client) instead of the XML `post`
/// path.
#[derive(Default)]
pub struct FakeHttpClient {
    responses: HashMap<String, (u16, String)>,
    post_responses: HashMap<String, (u16, String)>,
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
    gets: Mutex<Vec<String>>,
    puts: Mutex<Vec<(String, String)>>,
    deletes: Mutex<Vec<String>>,
}

impl FakeHttpClient {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with(self, url: &str, body: &str) -> Self {
        self.with_status(url, 200, body)
    }

    /// Add a canned response with an explicit status for a GET to `url`.
    pub fn with_status(mut self, url: &str, status: u16, body: &str) -> Self {
        self.responses
            .insert(url.to_string(), (status, body.to_string()));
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
    }

    /// Add a canned response for a POST to `url`.
    pub fn with_post(self, url: &str, body: &str) -> Self {
        self.with_post_status(url, 200, body)
    }

    /// Add a canned response with an explicit status for a POST to `url`.
    pub fn with_post_status(mut self, url: &str, status: u16, body: &str) -> Self {
        self.post_responses
            .insert(url.to_string(), (status, body.to_string()));
        self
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

    /// Whether each recorded POST carried HTTP Basic auth, in order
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

    /// The URLs fetched with Basic auth, in order.
    pub fn authed_gets(&self) -> Vec<String> {
        self.authed_gets.lock().unwrap().clone()
    }

    /// The URLs fetched with a bearer token, in order. Only the URL
    /// is recorded, never the token. Tests assert on this; production
    /// never calls it.
    pub fn bearer_gets(&self) -> Vec<String> {
        self.bearer_gets.lock().unwrap().clone()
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

/// Turn a canned (status, body) pair into the `HttpClient` result:
/// 2xx is the body, 404 is a not-found, 429 is a rate limit, and any
/// other status is a plain failure — except on a credentialed call
/// (`auth` true), where 401/403 is an auth rejection. A missing
/// canned response is a plain failure. The status mapping mirrors
/// the real client's (`map_ureq_error` / `map_ureq_auth_error` /
/// `map_ureq_webhook_error`), so
/// a test that cans a 429 exercises the same variant production
/// reads.
fn canned(
    responses: &HashMap<String, (u16, String)>,
    url: &str,
    missing: &str,
    auth: bool,
) -> Result<String, HttpError> {
    let Some((status, body)) = responses.get(url) else {
        return Err(HttpError::Other(format!("{missing} for {url}")));
    };
    match *status {
        200..=299 => Ok(body.clone()),
        400 => Err(HttpError::BadRequest(format!(
            "http status: {status} for {url}"
        ))),
        401 | 403 if auth => Err(HttpError::AuthRejected(format!(
            "http status: {status} for {url}"
        ))),
        404 => Err(HttpError::NotFound(format!(
            "http status: {status} for {url}"
        ))),
        429 => Err(HttpError::RateLimited(format!(
            "http status: {status} for {url}"
        ))),
        _ => Err(HttpError::Other(format!("http status: {status} for {url}"))),
    }
}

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
        self.post(url, body, None)
    }

    fn get(&self, url: &str) -> Result<String, HttpError> {
        self.stall_if_stalled(url);
        self.gets.lock().unwrap().push(url.to_string());
        canned(&self.responses, url, "no canned response", false)
    }

    fn get_auth(&self, url: &str, username: &str, password: &str) -> Result<String, HttpError> {
        let _ = (username, password);
        self.stall_if_stalled(url);
        self.authed_gets.lock().unwrap().push(url.to_string());
        canned(&self.responses, url, "no canned response", true)
    }

    fn get_bearer(&self, url: &str, token: &str) -> Result<String, HttpError> {
        // Only the URL is recorded, never the token: the token is a
        // credential, and a recorded token would leak into test
        // output on a failure. The canned status mapping is the
        // credentialed one, like `get_auth`: a 401/403 is an auth
        // rejection. A URL with a required token rejects any other
        // token first: the required token is a fixture the test
        // supplied, not a presented token recorded here.
        self.stall_if_stalled(url);
        self.bearer_gets.lock().unwrap().push(url.to_string());
        if let Some(required) = self.bearer_required.lock().unwrap().get(url) {
            if required != token {
                return Err(HttpError::AuthRejected(format!(
                    "http status: 401 for {url}"
                )));
            }
        }
        canned(&self.responses, url, "no canned response", true)
    }

    fn post(&self, url: &str, body: &str, auth: Option<(&str, &str)>) -> Result<String, HttpError> {
        self.posted_auth.lock().unwrap().push(auth.is_some());
        self.posted
            .lock()
            .unwrap()
            .push((url.to_string(), body.to_string()));
        canned(
            &self.post_responses,
            url,
            "no canned POST response",
            auth.is_some(),
        )
    }
}

/// Map a freshcrab [`HttpError`] to a [`geectl::error::GeectlError`].
/// An auth rejection is an auth failure; a 404 is a not-found, so
/// geectl's devel-project lookup can read it as "no devel project"
/// the way its own client does; any other failure is a network error,
/// with the original message kept. The 404 mapping is by variant,
/// not by the error text: the status decides it where the error is
/// built (`canned`, `map_ureq_error`), so a message change cannot
/// silently break the mapping.
fn map_geectl_error(e: &HttpError) -> geectl::error::GeectlError {
    use geectl::error::{ErrorKind, GeectlError};
    match e {
        HttpError::AuthRejected(msg) => GeectlError::new(ErrorKind::AuthFailed, msg.clone()),
        HttpError::BadRequest(msg) => GeectlError::new(ErrorKind::NetworkError, msg.clone()),
        HttpError::NotFound(msg) => GeectlError::new(ErrorKind::NotFound, msg.clone()),
        HttpError::RateLimited(msg) => GeectlError::new(ErrorKind::NetworkError, msg.clone()),
        HttpError::Other(msg) => GeectlError::new(ErrorKind::NetworkError, msg.clone()),
    }
}

/// Map a geectl error that names geectl's own credential variables
/// (`GEECTL_OBS_*`) to freshcrab's (`OSC_*`). Freshcrab users set
/// `OSC_USERNAME`/`OSC_PASSWORD`; geectl's no-credentials ConfigError
/// names its own variables, and that text reaches the user verbatim
/// through the open-SR check's warning. Only the variable names are
/// rewritten — the kind and the rest of the message are preserved —
/// and an error that names no `GEECTL_OBS_*` variable is returned
/// unchanged. Used at the seams where freshcrab consumes geectl's
/// no-credentials error for display (the open-SR check in `main`, the
/// worker's OBS failure paths).
///
/// Coupling: the rename matches geectl's exact no-credentials wording
/// by string replacement, so if geectl rewords that error the rename
/// silently stops matching and freshcrab shows `GEECTL_OBS_*` to its
/// users again. There is no structured form in-tree — a typed
/// no-credentials error would have to come from geectl. The coupling
/// is bounded by the pinning tests — `obs_credentials_error_names_osc_vars`
/// in `http.rs` (both parentheticals) and
/// `map_failure_to_outcome_maps_geectl_credential_names_and_preserves_kind`
/// in `worker.rs` (the API-key parenthetical) — so a geectl reword
/// fails the tests instead of passing silently.
pub fn map_obs_credentials_error(e: &geectl::error::GeectlError) -> geectl::error::GeectlError {
    use geectl::error::GeectlError;
    // The parenthetical is geectl's fixed no-credentials wording
    // (`ObsClient` in geectl's obs.rs): freshcrab has no password-file
    // variable, so the whole phrase maps to the `OSC_*` pair. geectl
    // 0.2.2 also offers an API-key alternative
    // (`GEECTL_OBS_APIKEY[_FILE]`); freshcrab reads no API key, so
    // that alternative is dropped from the phrase instead of named.
    // The single-name replaces below cover any other `GEECTL_OBS_*`
    // mention; `GEECTL_OBS_PASSWORD_FILE` goes first because it
    // contains `GEECTL_OBS_PASSWORD` as a prefix.
    let context = e
        .context
        .replace(
            "(GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD or GEECTL_OBS_PASSWORD_FILE)",
            "(OSC_USERNAME + OSC_PASSWORD)",
        )
        .replace(
            "(GEECTL_OBS_APIKEY[_FILE] or GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD[_FILE])",
            "(OSC_USERNAME + OSC_PASSWORD)",
        )
        .replace("GEECTL_OBS_PASSWORD_FILE", "OSC_PASSWORD")
        .replace("GEECTL_OBS_PASSWORD", "OSC_PASSWORD")
        .replace("GEECTL_OBS_USERNAME", "OSC_USERNAME");
    GeectlError::new(e.kind(), context)
}

/// Implement geectl's HTTP client for the fake, so the geectl OBS
/// client can run against canned responses in tests. This is NOT
/// `#[cfg(test)]`: integration tests link the library without
/// `cfg(test)`, so a test-gated impl would be invisible to them and
/// `tests/test_sr.rs` could not build a geectl client over the fake.
/// Production leaves this impl unused — the binary builds a geectl
/// `UreqClient` for the OBS client.
impl geectl::http::HttpClient for FakeHttpClient {
    fn get(&self, url: &str) -> Result<String, geectl::error::GeectlError> {
        <Self as HttpClient>::get(self, url).map_err(|e| map_geectl_error(&e))
    }

    fn get_with(
        &self,
        url: &str,
        credentials: &geectl::auth::Credentials,
    ) -> Result<String, geectl::error::GeectlError> {
        match credentials {
            geectl::auth::Credentials::Basic { username, password } => {
                // The fake's `get_auth` records the URL in `authed_gets`
                // and models a 401/403 as an auth rejection, exactly as
                // the production path does.
                <Self as HttpClient>::get_auth(self, url, username, password)
                    .map_err(|e| map_geectl_error(&e))
            }
            // No credentials (or a non-Basic pair, which OBS cannot
            // use): a plain unauthenticated read. That matches
            // geectl's transport, which passes `Credentials::None`
            // through to a plain GET (`apply_auth` and
            // `require_credentials_transport` both accept it); the
            // no-credentials ConfigError is raised by `ObsClient`
            // methods (`has_open_sr`, `create_request`) before any
            // HTTP call, so the fake leaves it unproduced.
            _ => <Self as HttpClient>::get(self, url).map_err(|e| map_geectl_error(&e)),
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

    fn post(
        &self,
        url: &str,
        body: &str,
        credentials: &geectl::auth::Credentials,
    ) -> Result<String, geectl::error::GeectlError> {
        let auth = match credentials {
            geectl::auth::Credentials::Basic { username, password } => {
                Some((username.as_str(), password.as_str()))
            }
            _ => None,
        };
        <Self as HttpClient>::post(self, url, body, auth).map_err(|e| map_geectl_error(&e))
    }

    // The remaining methods are unused by freshcrab's OBS flows (the
    // public reads, the open-SR search, the filing POST, and the
    // hygiene removals only need `get`, `get_with`, `get_bytes`,
    // `post`, `put`, and `delete`): they fail with a clear message
    // instead of silently succeeding.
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
        self.puts
            .lock()
            .unwrap()
            .push((url.to_string(), body.to_string()));
        let auth = matches!(credentials, geectl::auth::Credentials::Basic { .. });
        canned(&self.put_responses, url, "no canned put response", auth)
            .map_err(|e| map_geectl_error(&e))
    }

    fn put_file(
        &self,
        url: &str,
        _body: &str,
        _credentials: &geectl::auth::Credentials,
    ) -> Result<String, geectl::error::GeectlError> {
        Err(geectl::error::GeectlError::new(
            geectl::error::ErrorKind::NetworkError,
            format!("no canned put_file response for {url}"),
        ))
    }

    fn delete(
        &self,
        url: &str,
        credentials: &geectl::auth::Credentials,
    ) -> Result<String, geectl::error::GeectlError> {
        self.deletes.lock().unwrap().push(url.to_string());
        let auth = matches!(credentials, geectl::auth::Credentials::Basic { .. });
        canned(
            &self.delete_responses,
            url,
            "no canned delete response",
            auth,
        )
        .map_err(|e| map_geectl_error(&e))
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
        // A 401/403 on an unauthenticated read is a plain failure,
        // not an auth rejection: there are no credentials to reject.
        let denied = http.get("https://example.invalid/denied").unwrap_err();
        assert!(!denied.is_auth_rejected());
        assert!(!http
            .get("https://example.invalid/forbidden")
            .unwrap_err()
            .is_auth_rejected());
        // The same statuses on a credentialed call are auth rejections.
        assert!(http
            .get_auth("https://example.invalid/denied", "u", "p")
            .unwrap_err()
            .is_auth_rejected());
        assert!(http
            .get_auth("https://example.invalid/forbidden", "u", "p")
            .unwrap_err()
            .is_auth_rejected());
        // A 500 on a credentialed call is still a plain failure.
        assert!(!http
            .get_auth("https://example.invalid/broken", "u", "p")
            .unwrap_err()
            .is_auth_rejected());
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
        assert!(!http
            .get("https://example.invalid/unknown")
            .unwrap_err()
            .is_auth_rejected());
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
        use std::sync::mpsc;
        use std::sync::Arc;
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
        // A 401/403 on a bearer call is an auth rejection, like on
        // a Basic call; a 500 is a plain failure.
        assert!(http
            .get_bearer("https://example.invalid/denied", "tok-secret")
            .unwrap_err()
            .is_auth_rejected());
        assert!(http
            .get_bearer("https://example.invalid/forbidden", "tok-secret")
            .unwrap_err()
            .is_auth_rejected());
        assert!(!http
            .get_bearer("https://example.invalid/broken", "tok-secret")
            .unwrap_err()
            .is_auth_rejected());
        // A 404 is a not-found by status, on the fake as on the real client.
        assert!(http
            .get_bearer("https://example.invalid/missing", "tok-secret")
            .unwrap_err()
            .is_not_found());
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
            // Drain the body so the send completes.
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
            tx.send(text).unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{}",
                )
                .unwrap();
            stream.flush().unwrap();
        });
        let client = UreqClient::new();
        let body = client
            .post_json(&format!("http://{addr}/hook"), "{}")
            .unwrap();
        assert_eq!(body, "{}");
        server.join().unwrap();
        let headers = rx.recv().unwrap();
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
    fn obs_credentials_error_names_osc_vars() {
        use geectl::error::{ErrorKind, GeectlError};
        let err = GeectlError::new(
            ErrorKind::ConfigError,
            "checking for open submit requests requires OBS credentials (GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD or GEECTL_OBS_PASSWORD_FILE)",
        );
        let mapped = map_obs_credentials_error(&err);
        assert_eq!(mapped.kind(), ErrorKind::ConfigError);
        assert_eq!(
            mapped.context,
            "checking for open submit requests requires OBS credentials (OSC_USERNAME + OSC_PASSWORD)"
        );
        // The 0.2.2 wording offers an API-key alternative; freshcrab drops it.
        let api_key = GeectlError::new(
            ErrorKind::ConfigError,
            "checking for open submit requests requires OBS credentials (GEECTL_OBS_APIKEY[_FILE] or GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD[_FILE])",
        );
        assert_eq!(
            map_obs_credentials_error(&api_key).context,
            "checking for open submit requests requires OBS credentials (OSC_USERNAME + OSC_PASSWORD)"
        );
        // An error that names no GEECTL_OBS_* variable passes through.
        let other = GeectlError::new(ErrorKind::ConfigError, "some other config problem");
        assert_eq!(
            map_obs_credentials_error(&other).context,
            "some other config problem"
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
                password: "p".to_string(),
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
        assert!(GeectlHttpClient::put(
            &http,
            "https://example.invalid/x",
            "<x/>",
            &Credentials::None
        )
        .is_err());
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
            password: "p".to_string(),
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
}
