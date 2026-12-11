//! One shared error type for the crate's string-newtype errors.
//!
//! Each module keeps its own error newtype (`ConfigError`,
//! `QueueError`, ...) with its own `Display` prefix, but cross-layer
//! calls convert through `From` impls instead of formatting strings,
//! so the message survives and the receiving module's prefix applies.
//! `FreshcrabError` is the shared vocabulary: one value that can be
//! any module's error, with a matchable `kind()`, so a caller can
//! decide on the kind instead of re-deriving it from error text.
//!
//! Shared error vocabulary.
//!
//! The one UNKNOWN rule lives here and nowhere else: every "cannot
//! decide" outcome in the tree — a gate check that could not be
//! proven on this host (`CheckOutcome::Unknown`), a discovery leg
//! whose search failed (`LegOutcome::Unknown`), a forward verdict
//! that cannot be decided from its inputs (`ForwardVerdict::Unknown`)
//! — reads the same way: fail closed. Unknown is never proven,
//! never permitted, never complete, and nothing is filed on it.
//! Each enum keeps its own Unknown variant (the reason it carries
//! differs per domain), but whether a value IS unknown is answered
//! once, by [`IsUnknown`], so a new surface (a web-UI item page, a
//! Jira leaf) inherits the rule instead of re-deciding UNKNOWN vs
//! error vs default at its own call site. The watcher's
//! `Partial`/`Complete` fold is the same rule applied to packages:
//! any loss reads Partial, never Complete.
//!

use crate::config::ConfigError;
use crate::cve::CveError;
use crate::discovery::DiscoveryError;
use crate::discovery::LegOutcome;
use crate::forward::ForwardVerdict;
use crate::gates::CheckOutcome;
use crate::http::HttpError;
use crate::observer::BudgetError;
use crate::queue::QueueError;
use crate::review_queue::ReviewQueueError;
use crate::sources::SourceError;
use crate::worker::WorkerError;
use geectl::error::ErrorKind as GeectlErrorKind;
use geectl::error::GeectlError;
use std::fmt;

/// Which module an error comes from: the kind a caller matches on
/// instead of re-deriving it from error text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    Config,
    Queue,
    Discovery,
    Worker,
    Cve,
    Budget,
    ReviewQueue,
}

/// One error value from any module. The `Display` arms are the
/// per-module prefixes, so a shared error still reads as the
/// module's own error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FreshcrabError {
    Config(String),
    Queue(String),
    Discovery(String),
    Worker(String),
    Cve(String),
    Budget(String),
    ReviewQueue(String),
}

impl FreshcrabError {
    /// Which module this error comes from.
    pub fn kind(&self) -> ErrorKind {
        match self {
            FreshcrabError::Config(_) => ErrorKind::Config,
            FreshcrabError::Queue(_) => ErrorKind::Queue,
            FreshcrabError::Discovery(_) => ErrorKind::Discovery,
            FreshcrabError::Worker(_) => ErrorKind::Worker,
            FreshcrabError::Cve(_) => ErrorKind::Cve,
            FreshcrabError::Budget(_) => ErrorKind::Budget,
            FreshcrabError::ReviewQueue(_) => ErrorKind::ReviewQueue,
        }
    }

    /// The message without any module prefix.
    pub fn message(&self) -> &str {
        match self {
            FreshcrabError::Config(message)
            | FreshcrabError::Queue(message)
            | FreshcrabError::Discovery(message)
            | FreshcrabError::Worker(message)
            | FreshcrabError::Cve(message)
            | FreshcrabError::Budget(message)
            | FreshcrabError::ReviewQueue(message) => message,
        }
    }
}

impl fmt::Display for FreshcrabError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FreshcrabError::Config(message) => write!(f, "config error: {message}"),
            FreshcrabError::Queue(message) => write!(f, "queue error: {message}"),
            FreshcrabError::Discovery(message) => write!(f, "discovery error: {message}"),
            FreshcrabError::Worker(message) => write!(f, "worker error: {message}"),
            FreshcrabError::Cve(message) => write!(f, "cve error: {message}"),
            FreshcrabError::Budget(message) => write!(f, "budget error: {message}"),
            FreshcrabError::ReviewQueue(message) => write!(f, "review queue error: {message}"),
        }
    }
}

impl std::error::Error for FreshcrabError {}

/// A module error converts into the shared type carrying its own
/// variant, so the kind survives the crossing; converting back
/// unwraps the matching variant, and a foreign variant converts
/// through its bare message, so the message survives and the
/// receiving module's prefix applies.
impl From<ConfigError> for FreshcrabError {
    fn from(error: ConfigError) -> Self {
        FreshcrabError::Config(error.0)
    }
}

impl From<FreshcrabError> for ConfigError {
    fn from(error: FreshcrabError) -> Self {
        match error {
            FreshcrabError::Config(message) => ConfigError(message),
            other => ConfigError(other.message().to_string()),
        }
    }
}

impl From<QueueError> for FreshcrabError {
    fn from(error: QueueError) -> Self {
        FreshcrabError::Queue(error.0)
    }
}

impl From<FreshcrabError> for QueueError {
    fn from(error: FreshcrabError) -> Self {
        match error {
            FreshcrabError::Queue(message) => QueueError(message),
            other => QueueError(other.message().to_string()),
        }
    }
}

impl From<DiscoveryError> for FreshcrabError {
    fn from(error: DiscoveryError) -> Self {
        FreshcrabError::Discovery(error.0)
    }
}

impl From<FreshcrabError> for DiscoveryError {
    fn from(error: FreshcrabError) -> Self {
        match error {
            FreshcrabError::Discovery(message) => DiscoveryError(message),
            other => DiscoveryError(other.message().to_string()),
        }
    }
}

impl From<WorkerError> for FreshcrabError {
    fn from(error: WorkerError) -> Self {
        FreshcrabError::Worker(error.0)
    }
}

impl From<FreshcrabError> for WorkerError {
    fn from(error: FreshcrabError) -> Self {
        match error {
            FreshcrabError::Worker(message) => WorkerError(message),
            other => WorkerError(other.message().to_string()),
        }
    }
}

impl From<CveError> for FreshcrabError {
    fn from(error: CveError) -> Self {
        FreshcrabError::Cve(error.0)
    }
}

impl From<FreshcrabError> for CveError {
    fn from(error: FreshcrabError) -> Self {
        match error {
            FreshcrabError::Cve(message) => CveError(message),
            other => CveError(other.message().to_string()),
        }
    }
}

impl From<BudgetError> for FreshcrabError {
    fn from(error: BudgetError) -> Self {
        FreshcrabError::Budget(error.0)
    }
}

impl From<FreshcrabError> for BudgetError {
    fn from(error: FreshcrabError) -> Self {
        match error {
            FreshcrabError::Budget(message) => BudgetError(message),
            other => BudgetError(other.message().to_string()),
        }
    }
}

impl From<ReviewQueueError> for FreshcrabError {
    fn from(error: ReviewQueueError) -> Self {
        FreshcrabError::ReviewQueue(error.0)
    }
}

impl From<FreshcrabError> for ReviewQueueError {
    fn from(error: FreshcrabError) -> Self {
        match error {
            FreshcrabError::ReviewQueue(message) => ReviewQueueError(message),
            other => ReviewQueueError(other.message().to_string()),
        }
    }
}

/// A queue-store failure converts into a review-queue failure
/// carrying the same message: the store save is the review queue's
/// save, so the conversion is the message, not a rewording.
impl From<QueueError> for ReviewQueueError {
    fn from(error: QueueError) -> Self {
        ReviewQueueError(error.0)
    }
}

/// Whether a value is an UNKNOWN outcome: "cannot decide from the
/// inputs". The fail-closed reading is the same for every domain:
/// an unknown outcome never counts as proven, permitted, or
/// complete. Callers match on this predicate instead of restating
/// the rule per enum and per call site.
pub trait IsUnknown {
    /// True when the value is an UNKNOWN outcome.
    fn is_unknown(&self) -> bool;
}

impl IsUnknown for CheckOutcome {
    fn is_unknown(&self) -> bool {
        matches!(self, CheckOutcome::Unknown { .. })
    }
}

impl IsUnknown for LegOutcome {
    fn is_unknown(&self) -> bool {
        matches!(self, LegOutcome::Unknown(_))
    }
}

impl IsUnknown for ForwardVerdict {
    fn is_unknown(&self) -> bool {
        matches!(self, ForwardVerdict::Unknown)
    }
}

// ---------------------------------------------------------------------
// Error-kind mapping
//
// One module owns every conversion between `HttpError`, geectl's
// `GeectlError`, and the freshcrab error types, so a kind decision
// is made once here instead of re-derived from text (or from a
// foreign type's kind) at each call site. Every hop preserves the
// kind: a rate limit stays a rate limit, an auth rejection stays
// an auth rejection, a local store failure stays a local failure
// (it is never rendered as a geectl kind — see `store_error`).
//
// The one deliberate approximation is documented on the function
// that carries it (`http_to_geectl`): geectl 0.3.7 has no
// rate-limit kind, so the 429 distinction crosses that hop on the
// error's recorded HTTP status instead of its kind — the same
// shape geectl's own transport uses.

/// Map a freshcrab [`HttpError`] to a geectl `GeectlError`, the way
/// geectl's own transport maps a non-2xx response: an auth
/// rejection is an auth failure; a 404 is a not-found, so geectl's
/// devel-project lookup can read it as "no devel project" the way
/// its own client does; a 429 is transient — geectl maps 429 to
/// `ServerError`, never `NetworkError` — with the status recorded
/// on the error (`with_status(429)`) so the 429 distinction
/// survives the hop as structured data instead of text: a caller
/// that needs it reads [`is_rate_limited_geectl`], never the
/// message. Any other failure is a network error, with the
/// original message kept. The mapping keys on the variant, never
/// on the error text.
pub(crate) fn http_to_geectl(e: &HttpError) -> geectl::error::GeectlError {
    use geectl::error::{ErrorKind, GeectlError};
    match e {
        HttpError::AuthRejected(msg) => GeectlError::new(ErrorKind::AuthFailed, msg.clone()),
        HttpError::BadRequest(msg) => GeectlError::new(ErrorKind::NetworkError, msg.clone()),
        HttpError::NotFound(msg) => GeectlError::new(ErrorKind::NotFound, msg.clone()),
        HttpError::RateLimited(msg) => {
            GeectlError::new(ErrorKind::ServerError, msg.clone()).with_status(429)
        }
        HttpError::Other(msg) => GeectlError::new(ErrorKind::NetworkError, msg.clone()),
    }
}

/// True when a geectl error is a rate-limit rejection: the status
/// recorded by [`http_to_geectl`], never the error text. Geectl
/// 0.3.7 has no rate-limit kind, so the 429 distinction crosses
/// the `HttpError` → `GeectlError` hop on the recorded status —
/// the shape geectl's own transport uses (`with_status`), so a
/// caller can tell a 429 from any other `ServerError` without
/// parsing the context string.
pub(crate) fn is_rate_limited_geectl(e: &geectl::error::GeectlError) -> bool {
    e.status() == Some(429)
}

/// Map a geectl error that names geectl's own credential variables
/// (`GEECTL_OBS_*`) to freshcrab's (`OSC_*`). Freshcrab users set
/// `OSC_USERNAME`/`OSC_PASSWORD`; geectl's no-credentials
/// ConfigError names its own variables, and that text reaches the
/// user verbatim through the open-SR check's warning. Only the
/// variable names are rewritten — the kind and the rest of the
/// message are preserved — and an error that names no
/// `GEECTL_OBS_*` variable is returned unchanged. The rename is
/// owned once, here: every seam that consumes geectl's
/// no-credentials error for display (the open-SR check in `main`,
/// the worker's OBS failure paths, the hygiene check) calls this
/// one function.
///
/// Coupling: the rename matches geectl's exact no-credentials
/// wording by string replacement, so if geectl rewords that error
/// the rename silently stops matching and freshcrab shows
/// `GEECTL_OBS_*` to its users again. There is no structured form
/// in-tree — a typed no-credentials error would have to come from
/// geectl. The coupling is bounded by the pinning tests — the
/// `obs_credentials_error_names_osc_vars` test in `http.rs` (both
/// parentheticals) and
/// `map_failure_to_outcome_maps_geectl_credential_names_and_preserves_kind`
/// in `worker.rs` (the API-key parenthetical) — so a geectl reword
/// fails the tests instead of passing silently. Kind preservation
/// is guaranteed by construction (`GeectlError::new` with the
/// incoming kind) and pinned by the test below.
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

/// Map a keyed-call failure to a source error with fixed strings:
/// the error text may echo the request URL, and the token travels
/// in the header, so no failure carries either. The three strings
/// are the forge's own: the rate-limit string, the auth-rejection
/// string, and the generic failure string. A forge with no
/// distinct rate-limit string passes its generic string for both.
/// This is the single mapping point for keyed source calls: a
/// rate limit reads `Down` (skip, keep polling), an auth rejection
/// reads `AuthRejected` (stop the cycle, fail loudly), and any
/// other failure reads `Down`.
pub(crate) fn map_keyed_error(
    error: HttpError,
    rate_limited: &str,
    rejected: &str,
    failed: &str,
) -> SourceError {
    if error.is_rate_limited() {
        return SourceError::Down(rate_limited.to_string());
    }
    match error {
        HttpError::AuthRejected(_) => SourceError::AuthRejected(rejected.to_string()),
        _ => SourceError::Down(failed.to_string()),
    }
}

/// A queue-store write failure as a loud submitter error: a lost
/// save loses a filed decision, an escalation, or a retry, so the
/// run fails instead of exiting 0 with the mutation in memory
/// only. The store is local state, so the kind is InternalError,
/// never a forge error. Owned here so the one local-failure
/// conversion is made once, not re-derived per call site.
pub(crate) fn store_error(context: &str) -> geectl::error::GeectlError {
    use geectl::error::{ErrorKind, GeectlError};
    GeectlError::new(ErrorKind::InternalError, format!("submitter: {context}"))
}

/// Map a geectl search error to a source error: a malformed forge
/// response is a wrong response; an auth rejection is AuthRejected
/// — the poll stops the cycle loudly, the way the keyed-source
/// path reads it, never a per-cycle skip with a green exit; a
/// transient failure — network, timeout, config, or a transient
/// HTTP 5xx — is the forge down for this cycle. All three carry
/// only a fixed string naming the failure kind: the context may
/// quote the forge's own text, so it never reaches the outcome or
/// the daemon's stderr report.
pub(crate) fn map_search_error(e: GeectlError) -> SourceError {
    // An auth rejection is loud, never a skip: one bad OBS/Gitea
    // token pauses ingest until it is fixed, the same contract
    // the keyed-source path and the Jira search already keep.
    if e.kind() == GeectlErrorKind::AuthFailed {
        return SourceError::AuthRejected(format!(
            "geectl search failed ({:?}): the forge rejected the credentials",
            e.kind()
        ));
    }
    if e.kind() == GeectlErrorKind::ServerError && !is_transient_server_error(&e) {
        SourceError::WrongResponse(format!(
            "geectl search failed with a malformed forge response ({:?})",
            e.kind()
        ))
    } else {
        SourceError::Down(format!(
            "geectl search failed ({:?}): the forge is down for this cycle",
            e.kind()
        ))
    }
}

/// True when a geectl `ServerError` is a transient HTTP failure (429
/// or 5xx). The recorded status decides first — geectl's transport
/// attaches it when mapping a non-2xx response, so a 429 or 5xx
/// reads transient without parsing any text. A status-less error
/// falls back to the context shape geectl's HTTP layer writes:
/// `"<url> returned <code>"`, with the server's own diagnosis
/// appended as `": <summary>"` when the error body carried one.
/// The status is the code in that one position: the FIRST
/// shape-valid `returned` anchors the match — an http(s) URL token
/// right before it, exactly three digits right after it, and a
/// valid tail (the end of the string, the `": "` summary
/// separator, or a closing wrapper char when the phrase itself is
/// quoted). The geectl occurrence always precedes any server text
/// (geectl builds the `returned` context exactly once, in
/// `http.rs::status_action`, and the summary follows it), so a
/// later `returned` lives in the summary and is server text, and
/// a prose `returned` before the URL is not the status position.
/// A `ServerError` without that shape is a malformed wire answer
/// (an unparsable document, a body over the cap), not a failure
/// to retry — and if geectl ever changes the shape, the error
/// lands as a wrong response, loudly and per-forge, instead of
/// silently reclassifying.
fn is_transient_server_error(e: &GeectlError) -> bool {
    // The recorded status decides first: geectl's transport attaches
    // it when mapping a non-2xx response (`with_status`), so a 429
    // or 5xx reads transient without parsing any text. The text
    // parse below is the legacy shape, for status-less errors only
    // (hand-built errors, or a geectl older than the status field).
    if let Some(status) = e.status() {
        return is_rate_limited_geectl(e) || (500..=599).contains(&status);
    }
    let context = e.context.trim_end();
    // Scan `returned` occurrences left to right and take the FIRST
    // shape-valid one: an http(s) URL token right before it,
    // exactly three digits right after it, and a valid tail. The
    // geectl occurrence always precedes any server text (geectl
    // 0.3.0 builds the `returned` context exactly once, in
    // `http.rs::status_action`, and the summary follows it), so a
    // later `returned` lives in the summary: a 5xx mentioned there
    // does not make a 404 answer transient, and a prose `returned`
    // before the URL does not demote a 5xx to a wrong response.
    let mut rest = context;
    while let Some(idx) = rest.find(" returned ") {
        let before = &rest[..idx];
        let after = &rest[idx + " returned ".len()..];
        // The status position is the URL token immediately before
        // this `returned`: a prefix before it is geectl context
        // words, and the token may be wrapped in punctuation
        // (quotes, backticks, parens) or start a new line — strip
        // the wrapping and the token itself is the bare http(s) URL.
        if let Some(url_token) = before.split_whitespace().last() {
            let url = url_token.trim_matches(|c| {
                matches!(c, '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '<' | '>')
            });
            if url.starts_with("http://") || url.starts_with("https://") {
                let mut chars = after.chars();
                let code = match (chars.next(), chars.next(), chars.next()) {
                    (Some('4'), Some('2'), Some('9')) => Some(true),
                    (Some('5'), Some(a), Some(b)) if a.is_ascii_digit() && b.is_ascii_digit() => {
                        Some(true)
                    }
                    (Some(a), Some(b), Some(c))
                        if a.is_ascii_digit() && b.is_ascii_digit() && c.is_ascii_digit() =>
                    {
                        Some(false)
                    }
                    _ => None,
                };
                if let Some(transient) = code {
                    // Exactly three digits, then the end of the
                    // string, the summary separator, or a closing
                    // wrapper char (the `<url> returned <code>`
                    // phrase itself may be quoted): a fourth digit
                    // is a longer number, not an HTTP status, and
                    // any other tail is not geectl's shape.
                    let tail = chars.as_str();
                    let tail = tail
                        .strip_prefix(|c| matches!(c, '"' | '\'' | '`' | ')' | ']' | '>'))
                        .unwrap_or(tail);
                    if tail.is_empty() || tail.starts_with(':') {
                        return transient;
                    }
                }
            }
        }
        rest = after;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use geectl::error::{ErrorKind as GeectlErrorKind, GeectlError};

    #[test]
    fn shared_error_round_trips_each_module() {
        let cases: Vec<(FreshcrabError, ErrorKind, &str)> = vec![
            (
                ConfigError("bad key".to_string()).into(),
                ErrorKind::Config,
                "config error: bad key",
            ),
            (
                QueueError("no store".to_string()).into(),
                ErrorKind::Queue,
                "queue error: no store",
            ),
            (
                DiscoveryError("no packages".to_string()).into(),
                ErrorKind::Discovery,
                "discovery error: no packages",
            ),
            (
                WorkerError("no plan".to_string()).into(),
                ErrorKind::Worker,
                "worker error: no plan",
            ),
            (
                CveError("bad cve".to_string()).into(),
                ErrorKind::Cve,
                "cve error: bad cve",
            ),
            (
                BudgetError("no budget".to_string()).into(),
                ErrorKind::Budget,
                "budget error: no budget",
            ),
            (
                ReviewQueueError("no queue".to_string()).into(),
                ErrorKind::ReviewQueue,
                "review queue error: no queue",
            ),
        ];
        for (shared, kind, display) in cases {
            assert_eq!(shared.kind(), kind);
            assert_eq!(shared.to_string(), display);
            assert_eq!(shared.message(), display.split_once(": ").unwrap().1);
        }
    }

    #[test]
    fn converting_back_preserves_the_message() {
        let config: ConfigError = FreshcrabError::Config("bad key".to_string()).into();
        assert_eq!(config.0, "bad key");
        assert_eq!(config.to_string(), "config error: bad key");
        let queue: QueueError = FreshcrabError::Queue("no store".to_string()).into();
        assert_eq!(queue.0, "no store");
    }

    #[test]
    fn foreign_conversion_keeps_the_message_under_the_receiving_prefix() {
        let config: ConfigError = FreshcrabError::Queue("no store".to_string()).into();
        assert_eq!(config.0, "no store");
        assert_eq!(config.to_string(), "config error: no store");
    }

    #[test]
    fn queue_error_converts_to_review_queue_error() {
        let review: ReviewQueueError = ReviewQueueError::from(QueueError("no store".to_string()));
        assert_eq!(review.0, "no store");
        assert_eq!(review.to_string(), "review queue error: no store");
    }

    #[test]
    fn unknown_vocabulary_agrees_across_domains() {
        assert!(CheckOutcome::Unknown {
            reason: "no sandbox".to_string()
        }
        .is_unknown());
        assert!(!CheckOutcome::Pass.is_unknown());
        assert!(LegOutcome::Unknown("poll failed".to_string()).is_unknown());
        assert!(!LegOutcome::Known.is_unknown());
        assert!(!LegOutcome::Truncated { shown: 3 }.is_unknown());
        assert!(ForwardVerdict::Unknown.is_unknown());
        assert!(!ForwardVerdict::Due.is_unknown());
    }

    #[test]
    fn truncated_leg_is_neither_known_nor_unknown() {
        // The third leg state: a truncated leg is unproven like an
        // unknown one, but it is not an UNKNOWN outcome — its rows
        // are partial, not failed. `is_complete` requires Known,
        // so a truncated leg still fails completeness.
        let leg = LegOutcome::Truncated { shown: 3 };
        assert!(!leg.is_unknown());
        assert!(!leg.is_known());
    }
    #[test]
    fn http_to_geectl_preserves_rate_limit_as_server_error_with_status() {
        // Geectl's own transport maps 429 to ServerError (transient,
        // retryable), never NetworkError — the fake client must agree
        // with it, and the 429 distinction survives on the recorded
        // status, not in the message text.
        let mapped = http_to_geectl(&HttpError::RateLimited("http status: 429".to_string()));
        assert_eq!(mapped.kind(), GeectlErrorKind::ServerError);
        assert_eq!(mapped.status(), Some(429));
        assert!(is_rate_limited_geectl(&mapped));
        let other = http_to_geectl(&HttpError::Other("timeout".to_string()));
        assert_eq!(other.kind(), GeectlErrorKind::NetworkError);
        assert!(!is_rate_limited_geectl(&other));
    }

    #[test]
    fn http_to_geectl_preserves_auth_and_not_found_kinds() {
        let auth = http_to_geectl(&HttpError::AuthRejected("http status: 401".to_string()));
        assert_eq!(auth.kind(), GeectlErrorKind::AuthFailed);
        let missing = http_to_geectl(&HttpError::NotFound("http status: 404".to_string()));
        assert_eq!(missing.kind(), GeectlErrorKind::NotFound);
    }

    #[test]
    fn credential_rename_preserves_kind() {
        // The rename is a display rewrite only: the abort-vs-escalate
        // decision keys on the kind after it, so every kind must
        // survive the rename unchanged.
        for kind in [
            GeectlErrorKind::AuthFailed,
            GeectlErrorKind::ConfigError,
            GeectlErrorKind::NotFound,
            GeectlErrorKind::ServerError,
        ] {
            let renamed = map_obs_credentials_error(&GeectlError::new(
                kind,
                "set GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD".to_string(),
            ));
            assert_eq!(renamed.kind(), kind);
            assert!(!renamed.context.contains("GEECTL_OBS_"));
        }
    }

    #[test]
    fn map_keyed_error_routes_auth_rejection_to_auth_rejected() {
        // The H5 distinction: an auth rejection is never a skip.
        assert!(matches!(
            map_keyed_error(
                HttpError::AuthRejected("http status: 401".to_string()),
                "rate limited",
                "auth rejected",
                "failed",
            ),
            SourceError::AuthRejected(_)
        ));
        assert!(matches!(
            map_keyed_error(
                HttpError::RateLimited("http status: 429".to_string()),
                "rate limited",
                "auth rejected",
                "failed",
            ),
            SourceError::Down(_)
        ));
        assert!(matches!(
            map_keyed_error(
                HttpError::Other("timeout".to_string()),
                "rate limited",
                "auth rejected",
                "failed",
            ),
            SourceError::Down(_)
        ));
    }

    #[test]
    fn auth_failed_search_is_auth_rejected_not_down() {
        // An OBS/Gitea 401 stops the poll loudly, the way the
        // Jira search and the keyed-source path already read it —
        // never a per-cycle skip with a green exit.
        let auth = GeectlError::new(GeectlErrorKind::AuthFailed, "http status: 401");
        assert!(matches!(
            map_search_error(auth),
            SourceError::AuthRejected(_)
        ));
    }

    #[test]
    fn store_error_is_internal_never_forge() {
        let err = store_error("cannot save the review queue: boom");
        assert_eq!(err.kind(), GeectlErrorKind::InternalError);
        assert!(err.context.starts_with("submitter: "));
    }
    #[test]
    fn transient_5xx_is_down_malformed_is_wrong_response() {
        // A transient HTTP 5xx skips the forge for this cycle; a
        // malformed wire answer is a wrong response.
        let transient = GeectlError::new(
            GeectlErrorKind::ServerError,
            "https://api.opensuse.org/request returned 500",
        );
        assert!(matches!(map_search_error(transient), SourceError::Down(_)));
        let rate_limited = GeectlError::new(
            GeectlErrorKind::ServerError,
            "https://api.opensuse.org/request returned 429",
        );
        assert!(matches!(
            map_search_error(rate_limited),
            SourceError::Down(_)
        ));
        // The server's diagnosis follows the code after ": " and
        // is server text: a 5xx mentioned there does not make a
        // non-transient answer transient.
        let with_summary = GeectlError::new(
            GeectlErrorKind::ServerError,
            "https://api.opensuse.org/request returned 500: upstream timeout",
        );
        assert!(matches!(
            map_search_error(with_summary),
            SourceError::Down(_)
        ));
        let summary_mentions_5xx = GeectlError::new(
            GeectlErrorKind::ServerError,
            "https://api.opensuse.org/request returned 404: the gateway returned 500",
        );
        assert!(matches!(
            map_search_error(summary_mentions_5xx),
            SourceError::WrongResponse(_)
        ));
        // Plusky's counterexample: the summary quotes a 5xx URL,
        // but the answer's own status is 404 — the FIRST
        // shape-valid `returned` decides, so this is a wrong
        // response, not a transient failure.
        let summary_quotes_5xx_url = GeectlError::new(
            GeectlErrorKind::ServerError,
            "https://api.opensuse.org/request returned 404: see https://evil.example/x returned 500",
        );
        assert!(matches!(
            map_search_error(summary_quotes_5xx_url),
            SourceError::WrongResponse(_)
        ));
        // Wire data quoted in the context is not the status
        // position: the text before `returned` is prose here, not
        // the bare URL.
        let quoted_5xx = GeectlError::new(
            GeectlErrorKind::ServerError,
            "unexpected Gitea issue-search response: repository \"x returned 500 y\" is not owner/repo",
        );
        assert!(matches!(
            map_search_error(quoted_5xx),
            SourceError::WrongResponse(_)
        ));
        // A prefixed geectl context still carries the transient
        // status: the FIRST shape-valid `returned` anchors the
        // match, so context words before it do not demote a 5xx
        // to a wrong response — even when the prefix itself
        // contains `returned`.
        let prefixed = GeectlError::new(
            GeectlErrorKind::ServerError,
            "search failed: https://api.opensuse.org/request returned 500",
        );
        assert!(matches!(map_search_error(prefixed), SourceError::Down(_)));
        let prefix_returns = GeectlError::new(
            GeectlErrorKind::ServerError,
            "search failed: the request returned an error: https://api.opensuse.org/request returned 500",
        );
        assert!(matches!(
            map_search_error(prefix_returns),
            SourceError::Down(_)
        ));
        // A URL token wrapped in punctuation is still the status
        // position: the wrapping is stripped before the check.
        let backticked_url = GeectlError::new(
            GeectlErrorKind::ServerError,
            "search failed: `https://api.opensuse.org/request` returned 503",
        );
        assert!(matches!(
            map_search_error(backticked_url),
            SourceError::Down(_)
        ));
        let paren_url = GeectlError::new(
            GeectlErrorKind::ServerError,
            "search failed: (https://api.opensuse.org/request) returned 500",
        );
        assert!(matches!(map_search_error(paren_url), SourceError::Down(_)));
        let quoted_url = GeectlError::new(
            GeectlErrorKind::ServerError,
            "unexpected response: \"https://example.com/x returned 500\"",
        );
        assert!(matches!(map_search_error(quoted_url), SourceError::Down(_)));
        // ... and so is a URL starting a new line.
        let newline_url = GeectlError::new(
            GeectlErrorKind::ServerError,
            "search failed:\nhttps://api.opensuse.org/request returned 500",
        );
        assert!(matches!(
            map_search_error(newline_url),
            SourceError::Down(_)
        ));
        // A longer number is not a three-digit HTTP status.
        let four_digits = GeectlError::new(
            GeectlErrorKind::ServerError,
            "https://api.opensuse.org/request returned 5000",
        );
        assert!(matches!(
            map_search_error(four_digits),
            SourceError::WrongResponse(_)
        ));
        let malformed = GeectlError::new(
            GeectlErrorKind::ServerError,
            "unexpected OBS XML document: unclosed tag",
        );
        assert!(matches!(
            map_search_error(malformed),
            SourceError::WrongResponse(_)
        ));
        let timeout = GeectlError::new(GeectlErrorKind::Timeout, "timed out");
        assert!(matches!(map_search_error(timeout), SourceError::Down(_)));
    }

    #[test]
    fn recorded_status_beats_text_for_transience() {
        // A recorded status decides, even against misleading text:
        // a 429 whose context quotes a 404 is transient, and a 404
        // whose context quotes a 5xx is not. A status-less error
        // still keys on the text shape (legacy path, pinned by
        // `transient_5xx_is_down_malformed_is_wrong_response`).
        let status_429 = GeectlError::new(
            GeectlErrorKind::ServerError,
            "https://x returned 404: the gateway returned 500",
        )
        .with_status(429);
        assert!(matches!(map_search_error(status_429), SourceError::Down(_)));
        let status_404 = GeectlError::new(
            GeectlErrorKind::ServerError,
            "https://api.opensuse.org/request returned 500",
        )
        .with_status(404);
        assert!(matches!(
            map_search_error(status_404),
            SourceError::WrongResponse(_)
        ));
        let status_500 =
            GeectlError::new(GeectlErrorKind::ServerError, "unparsable document").with_status(500);
        assert!(matches!(map_search_error(status_500), SourceError::Down(_)));
    }
}
