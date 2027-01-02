//! Cross-module error conversions.
//!
//! Each module keeps its own error newtype (`ConfigError`,
//! `QueueError`, ...) with its own `Display` prefix; a queue-store
//! failure converts into a review-queue failure carrying the same
//! message, since the store save is the review queue's save. The
//! error-kind mapping between the crate's transport errors and
//! geectl's lives here too, so every conversion reads one way.
//!
//! The UNKNOWN rule.
//!
//! The one UNKNOWN rule lives here and nowhere else: every "cannot
//! decide" outcome in the tree — a gate check that could not be
//! proven on this host (`CheckOutcome::Unknown`), a discovery leg
//! whose search failed (`LegOutcome::Unknown`), a forward verdict
//! that cannot be decided from its inputs (`ForwardVerdict::Unknown`)
//! — reads the same way: fail closed. Unknown is never proven,
//! never permitted, never complete, and nothing is filed on it.
//! Each enum keeps its own Unknown variant (the reason it carries
//! differs per domain) and answers whether a value IS unknown with
//! its own inherent `is_unknown`, so a new surface (a web-UI item
//! page, a Jira leaf) inherits the rule instead of re-deciding
//! UNKNOWN vs error vs default at its own call site. The watcher's
//! `Partial`/`Complete` fold is the same rule applied to packages:
//! any loss reads Partial, never Complete.
//!

/// Marker phrase in run-level auth-rejection messages
/// (dispatcher collect/dispatch aborts). The daemon's auth
/// circuit breaker classifies pipeline failures by it; the
/// phrase lives here once so producers and the classifier
/// cannot drift apart.
pub const AUTH_REJECTED_MARKER: &str = "authentication rejected";

/// Marker prefix of `GateError::Auth`'s display (discovery.rs).
/// Single-sourced here for the same reason as
/// [`AUTH_REJECTED_MARKER`].
pub const GATE_AUTH_MARKER: &str = "dispatch gate auth error";

/// Marker phrase of the Bugzilla keyed-read auth rejection
/// (sources/bugwarden.rs). Single-sourced here for the same
/// reason as [`AUTH_REJECTED_MARKER`].
pub const BUGZILLA_AUTH_MARKER: &str = "bugzilla rejected the API key";

/// The run-level auth-rejection error text for `reason`, built
/// from [`AUTH_REJECTED_MARKER`] so every producer spells the
/// phrase the classifier reads, exactly once.
pub fn auth_rejected_error(reason: &str) -> String {
    format!("{AUTH_REJECTED_MARKER}: {reason}")
}

thread_local! {
    /// Auth rejection noted by a stage that swallows its error
    /// into a log line, drained by the daemon cycle to trip the
    /// circuit breaker. Thread-local: the daemon cycle is
    /// single-threaded, and stages run on it.
    static NOTED_AUTH_REJECTION: std::cell::RefCell<Option<AuthRejection>> =
        const { std::cell::RefCell::new(None) };
}

/// Note a swallowed stage error if it classifies as an auth
/// rejection (see [`classify_auth_rejection`]).
pub fn note_possible_auth_rejection(message: &str) {
    if let Some(kind) = classify_auth_rejection(message) {
        note_typed_auth_rejection(AuthRejection {
            kind: Some(kind),
            reason: message.to_string(),
        });
    }
}

/// Note an auth rejection known typed at the presentation site
/// (a geectl `AuthFailed`, a source `AuthRejected`): the reason
/// is classified for its kind, and a reason with no marker
/// phrase notes kindless and still trips the breaker.
pub fn note_auth_rejection(reason: String) {
    let kind = classify_auth_rejection(&reason);
    note_typed_auth_rejection(AuthRejection { kind, reason });
}

/// Note a rejection with its kind already classified: the first
/// noted rejection wins, later notes do not replace it. A
/// worker-noted rejection restored on the calling thread goes
/// through here, so its kind survives the restore instead of
/// being reclassified from the reason text.
pub(crate) fn note_typed_auth_rejection(rejection: AuthRejection) {
    NOTED_AUTH_REJECTION.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot.is_none() {
            *slot = Some(rejection);
        }
    });
}

/// Note a geectl error when its kind is an auth failure.
pub fn note_geectl_auth_rejection(error: &geectl::error::GeectlError) {
    if error.kind() == geectl::error::ErrorKind::AuthFailed {
        note_auth_rejection(error.to_string());
    }
}

/// Whether an auth rejection is noted and not yet drained:
/// per-item loops check this at their head and break, so a
/// rejected credential is presented once, not per record.
pub fn auth_rejection_noted() -> bool {
    NOTED_AUTH_REJECTION.with(|slot| slot.borrow().is_some())
}

/// The noted auth rejection, without draining it: a stop
/// message names the rejection that stopped the work, never
/// the credential that was never presented.
pub fn peek_auth_rejection() -> Option<AuthRejection> {
    NOTED_AUTH_REJECTION.with(|slot| slot.borrow().clone())
}

/// The refusal a credential-presenting call answers with once
/// a rejection is noted: the credential is not presented again
/// this cycle, so no sequence of calls can repeat a rejected
/// presentation within an item.
pub fn auth_guard_error() -> geectl::error::GeectlError {
    let noted = peek_auth_rejection()
        .map(|rejection| format!(" ({})", rejection.reason))
        .unwrap_or_default();
    geectl::error::GeectlError::new(
        geectl::error::ErrorKind::AuthFailed,
        auth_rejected_error(&format!(
            "credentials already rejected this cycle{noted}; not presenting them again"
        )),
    )
}

/// Refuse when a rejection is already noted, for a call site
/// that cannot wrap its result (an `Option` answer, a filing
/// error): the credential is not presented again this cycle.
pub fn auth_guard() -> Result<(), geectl::error::GeectlError> {
    if auth_rejection_noted() {
        Err(auth_guard_error())
    } else {
        Ok(())
    }
}

/// Run one credential-presenting geectl call under the auth
/// guard: refused without presenting when a rejection is
/// already noted, and an `AuthFailed` answer is noted at the
/// presentation site so every later call in the sequence is
/// refused the same way. The shared layer every production
/// gateway/source call goes through, so a caller that swallows
/// the error cannot present the credential again by accident.
pub fn guarded_geectl<T>(
    call: impl FnOnce() -> Result<T, geectl::error::GeectlError>,
) -> Result<T, geectl::error::GeectlError> {
    if auth_rejection_noted() {
        return Err(auth_guard_error());
    }
    let result = call();
    if let Err(error) = &result {
        note_geectl_auth_rejection(error);
    }
    result
}

/// Drain a noted auth rejection's reason, if any.
pub fn take_auth_rejection() -> Option<String> {
    take_typed_auth_rejection().map(|rejection| rejection.reason)
}

/// Drain a noted auth rejection with its kind, if any: the
/// daemon breaker trip log names the kind, and the breaker
/// records the reason.
pub fn take_typed_auth_rejection() -> Option<AuthRejection> {
    NOTED_AUTH_REJECTION.with(|slot| slot.borrow_mut().take())
}

/// A noted auth rejection: the typed kind when the message
/// classified, and the reason text the breaker records. A
/// rejection noted from a typed error whose message carries no
/// marker phrase has no kind; it trips the breaker the same.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthRejection {
    pub kind: Option<AuthRejectionKind>,
    pub reason: String,
}

impl AuthRejection {
    /// The operator label for this rejection kind, named in the
    /// daemon breaker trip log. A kindless rejection is
    /// unclassified; the fallback lives here so every handler
    /// names it the same.
    pub fn kind_label(&self) -> &'static str {
        self.kind
            .map(AuthRejectionKind::label)
            .unwrap_or("unclassified")
    }
}

/// The typed kind of an auth rejection, classified once at this
/// shared layer. Callers that still hold a typed error note the
/// rejection directly (`note_auth_rejection`,
/// `note_geectl_auth_rejection`); this kind is for the boundary
/// where a stage already swallowed its error into a message, so
/// the classification decision — which phrases count, and what
/// they mean — lives here and nowhere else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthRejectionKind {
    /// Our own run-level marker (`auth_rejected_error`).
    RunLevel,
    /// The dispatch gate's auth error.
    Gate,
    /// A generic authentication-failed phrase from a forge.
    AuthenticationFailed,
    /// An HTTP 401 status rendered into a message.
    Http401,
    /// A token/credential rejection phrase.
    TokenRejected,
    /// SSH publickey refusal.
    SshPublickey,
    /// The Bugzilla keyed-read rejection.
    BugzillaKey,
}

impl AuthRejectionKind {
    /// The operator label for this kind, named in the daemon
    /// breaker trip log.
    pub fn label(self) -> &'static str {
        match self {
            Self::RunLevel => "run-level",
            Self::Gate => "dispatch gate",
            Self::AuthenticationFailed => "authentication failed",
            Self::Http401 => "http 401",
            Self::TokenRejected => "token rejected",
            Self::SshPublickey => "ssh publickey",
            Self::BugzillaKey => "bugzilla key",
        }
    }

    /// The marker phrase this kind is recognised by. Single-sourced
    /// here so producers and the classifier cannot drift apart.
    pub fn marker(self) -> &'static str {
        match self {
            Self::RunLevel => AUTH_REJECTED_MARKER,
            Self::Gate => GATE_AUTH_MARKER,
            Self::AuthenticationFailed => "authentication failed",
            Self::Http401 => "http status: 401",
            Self::TokenRejected => "token rejected",
            Self::SshPublickey => "Permission denied (publickey",
            Self::BugzillaKey => BUGZILLA_AUTH_MARKER,
        }
    }
}

/// Classify a stage error message as an auth rejection, for
/// stages that swallow errors into logs/reports (their error
/// kinds are lost by then). The markers are the phrases our own
/// layers and geectl's `AuthFailed` display produce; a match
/// trips the daemon's auth circuit breaker. Returns the typed
/// kind; `auth_rejection_reason` is the message-carrying form.
pub fn classify_auth_rejection(message: &str) -> Option<AuthRejectionKind> {
    // Specific markers precede the generic phrases: a message
    // carrying both is the specific kind.
    const KINDS: [AuthRejectionKind; 7] = [
        AuthRejectionKind::RunLevel,
        AuthRejectionKind::Gate,
        AuthRejectionKind::BugzillaKey,
        AuthRejectionKind::SshPublickey,
        AuthRejectionKind::Http401,
        AuthRejectionKind::AuthenticationFailed,
        AuthRejectionKind::TokenRejected,
    ];
    if let Some(kind) = KINDS
        .iter()
        .copied()
        .find(|kind| message.contains(kind.marker()))
    {
        return Some(kind);
    }
    // Legacy generic phrases with no kind of their own read as a
    // token rejection: the credential was presented and refused.
    ["auth rejected", "rejected the credentials"]
        .iter()
        .any(|marker| message.contains(marker))
        .then_some(AuthRejectionKind::TokenRejected)
}

/// The message-carrying form of `classify_auth_rejection`: the
/// reason the breaker records is the stage message itself.
pub fn auth_rejection_reason(message: &str) -> Option<String> {
    classify_auth_rejection(message).map(|_| message.to_string())
}

use crate::http::HttpError;
use crate::queue::QueueError;
use crate::review_queue::ReviewQueueError;
use crate::sources::{Refusal, SourceError};
use geectl::error::ErrorKind as GeectlErrorKind;
use geectl::error::GeectlError;

/// A queue-store failure converts into a review-queue failure
/// carrying the same message: the store save is the review queue's
/// save, so the conversion is the message, not a rewording.
impl From<QueueError> for ReviewQueueError {
    fn from(error: QueueError) -> Self {
        ReviewQueueError::new(error.0)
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
// The 429 distinction crosses the `http_to_geectl` hop on the
// `RateLimited` kind, with the status recorded alongside — the
// same shape geectl's own transport produces.

/// Map a freshcrab [`HttpError`] to a geectl `GeectlError`, the way
/// geectl's own transport maps a non-2xx response: an auth
/// rejection is an auth failure; a 404 is a not-found, so geectl's
/// devel-project lookup can read it as "no devel project" the way
/// its own client does; every variant naming one HTTP status
/// records that status on the error, like geectl's transport
/// does — geectl leaves key on the recorded status (a 404
/// `_meta` or `_scmsync.obsinfo` is a fact, not a failure), so
/// dropping it would turn those facts into errors; a 429 maps
/// to geectl's `RateLimited`
/// kind, never `NetworkError`, with the status recorded on the
/// error (`with_status(429)`) so the distinction survives the
/// hop as structured data instead of text: a caller that needs
/// it reads [`is_rate_limited_geectl`], never the message. A timeout is geectl's
/// `Timeout` kind, so the timeout
/// distinction survives the hop the same way. Any other failure is
/// a network error, with the original message kept. The mapping
/// keys on the variant, never on the error text.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn http_to_geectl(e: &HttpError) -> geectl::error::GeectlError {
    use geectl::error::{ErrorKind, GeectlError};
    match e {
        HttpError::AuthRejected(msg) => {
            GeectlError::new(ErrorKind::AuthFailed, msg.clone()).with_status(401)
        }
        // Geectl has one kind for authorization failures (401/403),
        // so the distinction does not survive this hop: it only
        // matters inside freshcrab's own sources.
        HttpError::Forbidden(msg) => {
            GeectlError::new(ErrorKind::AuthFailed, msg.clone()).with_status(403)
        }
        HttpError::BadRequest(msg) => {
            GeectlError::new(ErrorKind::NetworkError, msg.clone()).with_status(400)
        }
        HttpError::NotFound(msg) => {
            GeectlError::new(ErrorKind::NotFound, msg.clone()).with_status(404)
        }
        HttpError::RateLimited(msg) => {
            GeectlError::new(ErrorKind::RateLimited, msg.clone()).with_status(429)
        }
        HttpError::Timeout(msg) => GeectlError::new(ErrorKind::Timeout, msg.clone()),
        HttpError::Transient(msg) => GeectlError::new(ErrorKind::NetworkError, msg.clone()),
        HttpError::BodyTooLarge(msg) => GeectlError::new(ErrorKind::ContentTooLarge, msg.clone()),
        HttpError::Other(msg) => GeectlError::new(ErrorKind::NetworkError, msg.clone()),
    }
}

/// True when a geectl error is a rate-limit rejection: the
/// `RateLimited` kind, or a recorded 429 status on an error
/// from a path that maps by status — so a caller can tell a
/// 429 from any other failure without parsing the context.
pub(crate) fn is_rate_limited_geectl(e: &geectl::error::GeectlError) -> bool {
    e.kind() == GeectlErrorKind::RateLimited || e.status() == Some(429)
}

/// The refusal a geectl failure is, in the one classification
/// (`crate::sources::Refusal`) every credential-presenting
/// sequence reads: `AuthFailed` is the auth refusal (geectl
/// folds 401/403 into it, so there is no separate forbidden
/// state on this arm), a rate limit is the kind or a recorded
/// 429, and missing or unforwarded credentials are the
/// not-configured refusal. Everything else is a per-unit
/// failure a sequence may continue past.
pub(crate) fn geectl_refusal(e: &geectl::error::GeectlError) -> Option<Refusal> {
    if e.kind() == GeectlErrorKind::AuthFailed {
        Some(Refusal::Auth)
    } else if is_rate_limited_geectl(e) {
        Some(Refusal::RateLimited)
    } else if matches!(
        e.kind(),
        GeectlErrorKind::MissingCredentials | GeectlErrorKind::CredentialsNotForwarded
    ) {
        Some(Refusal::NotConfigured)
    } else {
        None
    }
}

/// Map a keyed-call failure to a source error with fixed strings:
/// the error text may echo the request URL, and the token travels
/// in the header, so no failure carries either. The four strings
/// are the forge's own: the rate-limit string, the auth-rejection
/// string, the forbidden string, and the generic failure string.
/// A forge with no distinct rate-limit string passes its generic
/// string for both. This is the single mapping point for keyed
/// source calls: a rate limit reads `RateLimited` (typed, so a
/// sequence stops on the kind, never on the string), an auth
/// rejection reads `AuthRejected` (stop the cycle, fail
/// loudly), a forbidden reads `Forbidden` (the caller decides
/// whether it is per-repo or loud), and any other failure reads
/// `Down`.
pub(crate) fn map_keyed_error(
    error: HttpError,
    rate_limited: &str,
    rejected: &str,
    forbidden: &str,
    failed: &str,
) -> SourceError {
    if error.is_rate_limited() {
        return SourceError::RateLimited(rate_limited.to_string());
    }
    match error {
        HttpError::AuthRejected(_) => SourceError::AuthRejected(rejected.to_string()),
        HttpError::Forbidden(_) => SourceError::Forbidden(forbidden.to_string()),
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

/// Map a geectl search error to a source error, reading the one
/// refusal classification (`geectl_refusal`): an auth rejection
/// is AuthRejected — the poll stops the cycle loudly, the way
/// the keyed-source path reads it, never a per-cycle skip with a
/// green exit; a rate limit is RateLimited, so the scoped
/// searches stop with the answered repos standing; missing
/// credentials are NotConfigured; a malformed forge response is
/// a wrong response; a transient failure — network, timeout,
/// config, or a transient HTTP 5xx — is the forge down for this
/// cycle. All carry only a fixed string naming the failure
/// kind: the context may quote the forge's own text, so it
/// never reaches the outcome or the daemon's stderr report.
pub(crate) fn map_search_error(e: GeectlError) -> SourceError {
    // An auth rejection is loud, never a skip: one bad OBS/Gitea
    // token pauses ingest until it is fixed, the same contract
    // the keyed-source path and the Jira search already keep.
    match geectl_refusal(&e) {
        Some(Refusal::Auth) => {
            return SourceError::AuthRejected(format!(
                "geectl search failed ({:?}): the forge rejected the credentials",
                e.kind()
            ));
        }
        Some(Refusal::RateLimited) => {
            return SourceError::RateLimited(format!(
                "geectl search failed ({:?}): rate limit reached",
                e.kind()
            ));
        }
        Some(Refusal::NotConfigured) => {
            return SourceError::NotConfigured(format!(
                "geectl search failed ({:?}): credentials are not configured",
                e.kind()
            ));
        }
        // Geectl folds forbidden into AuthFailed; no separate
        // state reaches here.
        Some(Refusal::Forbidden) | None => {}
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
/// or 5xx). The recorded status decides: geectl's transport attaches
/// it when mapping a non-2xx response, and a 429 carries the
/// `RateLimited` kind. A status-less `ServerError` is a malformed
/// wire answer (an unparsable document, a body over the cap), not a
/// failure to retry — it lands as a wrong response, loudly and
/// per-forge, instead of silently reclassifying.
fn is_transient_server_error(e: &GeectlError) -> bool {
    is_rate_limited_geectl(e)
        || e.status()
            .is_some_and(|status| (500..=599).contains(&status))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::LegOutcome;
    use crate::forward::ForwardVerdict;
    use crate::gates::CheckOutcome;
    use geectl::error::{ErrorKind as GeectlErrorKind, GeectlError};

    #[test]
    fn auth_rejected_error_spells_the_marker() {
        assert_eq!(
            auth_rejected_error("bad token"),
            "authentication rejected: bad token"
        );
        assert_eq!(
            auth_rejection_reason(&auth_rejected_error("bad token")).as_deref(),
            Some("authentication rejected: bad token")
        );
    }

    #[test]
    fn auth_rejection_reason_classifies_markers_only() {
        for message in [
            "authentication rejected: x",
            "dispatch gate auth error: x",
            "authentication failed",
            "http status: 401",
            "auth rejected",
            "token rejected",
            "rejected the credentials",
            "Permission denied (publickey).",
            "bugzilla rejected the API key",
        ] {
            assert_eq!(
                auth_rejection_reason(message).as_deref(),
                Some(message),
                "{message}"
            );
        }
        assert_eq!(auth_rejection_reason("connection timed out"), None);
        assert_eq!(auth_rejection_reason(""), None);
    }

    #[test]
    fn classify_auth_rejection_kinds_are_typed() {
        for (message, kind) in [
            ("authentication rejected: x", AuthRejectionKind::RunLevel),
            ("dispatch gate auth error: x", AuthRejectionKind::Gate),
            (
                "authentication failed",
                AuthRejectionKind::AuthenticationFailed,
            ),
            ("http status: 401", AuthRejectionKind::Http401),
            ("token rejected", AuthRejectionKind::TokenRejected),
            ("auth rejected", AuthRejectionKind::TokenRejected),
            ("rejected the credentials", AuthRejectionKind::TokenRejected),
            (
                "authentication rejected: token rejected",
                AuthRejectionKind::RunLevel,
            ),
            (
                "Permission denied (publickey).",
                AuthRejectionKind::SshPublickey,
            ),
            (
                "bugzilla rejected the API key",
                AuthRejectionKind::BugzillaKey,
            ),
        ] {
            assert_eq!(classify_auth_rejection(message), Some(kind), "{message}");
        }
        assert_eq!(classify_auth_rejection("connection timed out"), None);
    }

    #[test]
    fn noted_auth_rejection_carries_its_kind() {
        let _ = take_typed_auth_rejection();
        note_possible_auth_rejection("http status: 401 from the forge");
        let noted = take_typed_auth_rejection().expect("noted");
        assert_eq!(noted.kind, Some(AuthRejectionKind::Http401));
        assert_eq!(noted.kind_label(), "http 401");
        assert_eq!(noted.reason, "http status: 401 from the forge");
        // A typed-site note with no marker phrase has no kind and
        // still drains as a rejection.
        note_auth_rejection("credentials refused".to_string());
        let noted = take_typed_auth_rejection().expect("noted");
        assert_eq!(noted.kind, None);
        assert_eq!(noted.kind_label(), "unclassified");
        assert_eq!(noted.reason, "credentials refused");
    }

    #[test]
    fn noted_auth_rejection_drains_once_and_guards() {
        let _ = take_auth_rejection();
        assert!(!auth_rejection_noted());
        assert!(auth_guard().is_ok());
        note_auth_rejection("first".to_string());
        // The first noted reason wins; later notes do not replace it.
        note_auth_rejection("second".to_string());
        assert!(auth_rejection_noted());
        let guard = auth_guard().unwrap_err();
        assert_eq!(guard.kind(), GeectlErrorKind::AuthFailed);
        assert!(guard.to_string().contains(AUTH_REJECTED_MARKER));
        assert_eq!(take_auth_rejection().as_deref(), Some("first"));
        assert!(!auth_rejection_noted());
        assert_eq!(take_auth_rejection(), None);
        assert!(auth_guard().is_ok());
    }

    #[test]
    fn note_possible_and_geectl_auth_rejections() {
        let _ = take_auth_rejection();
        note_possible_auth_rejection("connection timed out");
        assert!(!auth_rejection_noted());
        note_possible_auth_rejection("http status: 401 from api");
        assert_eq!(
            take_auth_rejection().as_deref(),
            Some("http status: 401 from api")
        );
        let other = GeectlError::new(GeectlErrorKind::NotFound, "missing");
        note_geectl_auth_rejection(&other);
        assert!(!auth_rejection_noted());
        let auth = GeectlError::new(GeectlErrorKind::AuthFailed, "bad key");
        note_geectl_auth_rejection(&auth);
        assert!(auth_rejection_noted());
        assert!(take_auth_rejection().is_some_and(|reason| reason.contains("bad key")));
    }

    #[test]
    fn queue_error_converts_to_review_queue_error() {
        let review: ReviewQueueError = ReviewQueueError::from(QueueError("no store".to_string()));
        assert_eq!(review.0, "no store");
        assert_eq!(review.to_string(), "review queue error: no store");
    }

    #[test]
    fn unknown_vocabulary_agrees_across_domains() {
        assert!(
            CheckOutcome::Unknown {
                reason: "no sandbox".to_string()
            }
            .is_unknown()
        );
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
    fn http_to_geectl_preserves_rate_limit_kind_with_status() {
        // Geectl's own transport maps 429 to the RateLimited kind,
        // never NetworkError — the fake client must agree with it,
        // and the 429 distinction survives on kind and recorded
        // status, not in the message text.
        let mapped = http_to_geectl(&HttpError::RateLimited("http status: 429".to_string()));
        assert_eq!(mapped.kind(), GeectlErrorKind::RateLimited);
        assert_eq!(mapped.status(), Some(429));
        assert!(is_rate_limited_geectl(&mapped));
        let other = http_to_geectl(&HttpError::Other("timeout".to_string()));
        assert_eq!(other.kind(), GeectlErrorKind::NetworkError);
        assert!(!is_rate_limited_geectl(&other));
    }

    #[test]
    fn http_to_geectl_maps_timeout_to_the_timeout_kind() {
        // A timeout crosses the hop as geectl's Timeout kind, not
        // NetworkError: a caller that retries on timeouts keys on
        // the kind, never on the message text.
        let mapped = http_to_geectl(&HttpError::Timeout("timed out".to_string()));
        assert_eq!(mapped.kind(), GeectlErrorKind::Timeout);
        assert!(!is_rate_limited_geectl(&mapped));
    }

    #[test]
    fn http_to_geectl_preserves_auth_and_not_found_kinds() {
        let auth = http_to_geectl(&HttpError::AuthRejected("http status: 401".to_string()));
        assert_eq!(auth.kind(), GeectlErrorKind::AuthFailed);
        // Geectl has one kind for authorization failures, so a
        // forbidden crosses the hop as an auth failure too — the
        // 401/403 distinction only matters inside freshcrab.
        let forbidden = http_to_geectl(&HttpError::Forbidden("http status: 403".to_string()));
        assert_eq!(forbidden.kind(), GeectlErrorKind::AuthFailed);
        let missing = http_to_geectl(&HttpError::NotFound("http status: 404".to_string()));
        assert_eq!(missing.kind(), GeectlErrorKind::NotFound);
        // The recorded status crosses too, like geectl's own
        // transport: its leaves read a 404 status as a fact
        // (no devel mapping, no obsinfo), never the kind alone.
        assert_eq!(auth.status(), Some(401));
        assert_eq!(forbidden.status(), Some(403));
        assert_eq!(missing.status(), Some(404));
        let bad = http_to_geectl(&HttpError::BadRequest("http status: 400".to_string()));
        assert_eq!(bad.status(), Some(400));
    }

    #[test]
    fn map_keyed_error_routes_auth_rejection_to_auth_rejected() {
        // An auth rejection is never a skip.
        assert!(matches!(
            map_keyed_error(
                HttpError::AuthRejected("http status: 401".to_string()),
                "rate limited",
                "auth rejected",
                "forbidden",
                "failed",
            ),
            SourceError::AuthRejected(_)
        ));
        assert!(matches!(
            map_keyed_error(
                HttpError::RateLimited("http status: 429".to_string()),
                "rate limited",
                "auth rejected",
                "forbidden",
                "failed",
            ),
            SourceError::RateLimited(_)
        ));
        assert!(matches!(
            map_keyed_error(
                HttpError::Other("timeout".to_string()),
                "rate limited",
                "auth rejected",
                "forbidden",
                "failed",
            ),
            SourceError::Down(_)
        ));
    }

    #[test]
    fn map_keyed_error_routes_forbidden_to_forbidden() {
        // A 403 is a permission denial, not a credential rejection:
        // it reads Forbidden, never AuthRejected, so the caller can
        // scope it per repository instead of stopping loudly.
        assert!(matches!(
            map_keyed_error(
                HttpError::Forbidden("http status: 403".to_string()),
                "rate limited",
                "auth rejected",
                "forbidden",
                "failed",
            ),
            SourceError::Forbidden(_)
        ));
        assert!(!matches!(
            map_keyed_error(
                HttpError::Forbidden("http status: 403".to_string()),
                "rate limited",
                "auth rejected",
                "forbidden",
                "failed",
            ),
            SourceError::AuthRejected(_)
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
        // malformed wire answer is a wrong response. Only the
        // recorded status (or the RateLimited kind) decides — the
        // context text never does.
        let transient =
            GeectlError::new(GeectlErrorKind::ServerError, "internal error").with_status(500);
        assert!(matches!(map_search_error(transient), SourceError::Down(_)));
        let rate_limited = GeectlError::new(GeectlErrorKind::RateLimited, "http status: 429");
        assert!(matches!(
            map_search_error(rate_limited),
            SourceError::RateLimited(_)
        ));
        let rate_limited_status = GeectlError::new(
            GeectlErrorKind::ServerError,
            "https://api.opensuse.org/request returned 429",
        )
        .with_status(429);
        assert!(matches!(
            map_search_error(rate_limited_status),
            SourceError::RateLimited(_)
        ));
        let missing = GeectlError::new(GeectlErrorKind::MissingCredentials, "no token");
        assert!(matches!(
            map_search_error(missing),
            SourceError::NotConfigured(_)
        ));
        // A 404 stays a wrong response even when its text quotes a 5xx.
        let not_found = GeectlError::new(
            GeectlErrorKind::ServerError,
            "https://api.opensuse.org/request returned 404: the gateway returned 500",
        )
        .with_status(404);
        assert!(matches!(
            map_search_error(not_found),
            SourceError::WrongResponse(_)
        ));
        // A status-less ServerError is a malformed wire answer, even
        // when its text carries a 5xx: the text shape no longer
        // decides.
        let status_less = GeectlError::new(
            GeectlErrorKind::ServerError,
            "https://api.opensuse.org/request returned 500",
        );
        assert!(matches!(
            map_search_error(status_less),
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
        // never reads transient from its text.
        let status_429 = GeectlError::new(
            GeectlErrorKind::ServerError,
            "https://x returned 404: the gateway returned 500",
        )
        .with_status(429);
        assert!(matches!(
            map_search_error(status_429),
            SourceError::RateLimited(_)
        ));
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
        let status_less = GeectlError::new(
            GeectlErrorKind::ServerError,
            "https://api.opensuse.org/request returned 500",
        );
        assert!(matches!(
            map_search_error(status_less),
            SourceError::WrongResponse(_)
        ));
    }
}

#[cfg(test)]
mod auth_marker_tests {
    use super::auth_rejection_reason;

    #[test]
    fn auth_rejection_reason_classifies_known_phrases() {
        // One case per producer shape: dispatcher/pipeline
        // marker, gate marker, geectl AuthFailed display, the
        // recorded HTTP status, source/token/jira phrasings,
        // SSH publickey, and the Bugzilla keyed read.
        for message in [
            "OBS authentication rejected (x)",
            "authentication rejected: x",
            "dispatch gate auth error: x",
            "authentication failed: x",
            "http status: 401",
            "source auth rejected: x",
            "github token rejected",
            "geectl search failed (AuthFailed): the forge rejected the credentials",
            "Permission denied (publickey).",
            "source auth rejected: bugzilla rejected the API key",
        ] {
            assert!(
                auth_rejection_reason(message).is_some(),
                "not classified: {message}"
            );
        }
        assert!(auth_rejection_reason("connection refused").is_none());
        assert!(auth_rejection_reason("cannot list maintained packages").is_none());
    }

    #[test]
    fn guarded_geectl_refuses_after_noted_rejection_without_presenting() {
        // The shared guard behind the production gateway/source
        // methods: an AuthFailed answer is noted at the site,
        // and the next call in the sequence is refused without
        // presenting — the acting mid-record shape.
        let _ = super::take_auth_rejection();
        let calls = std::cell::Cell::new(0);
        let first: Result<(), geectl::error::GeectlError> = super::guarded_geectl(|| {
            calls.set(calls.get() + 1);
            Err(geectl::error::GeectlError::new(
                geectl::error::ErrorKind::AuthFailed,
                "unauthorized",
            ))
        });
        assert_eq!(
            first.unwrap_err().kind(),
            geectl::error::ErrorKind::AuthFailed
        );
        assert!(super::auth_rejection_noted());
        let second: Result<(), geectl::error::GeectlError> = super::guarded_geectl(|| {
            calls.set(calls.get() + 1);
            Ok(())
        });
        assert_eq!(
            second.unwrap_err().kind(),
            geectl::error::ErrorKind::AuthFailed
        );
        assert_eq!(calls.get(), 1, "the rejected credential presented once");
        let _ = super::take_auth_rejection();
    }

    #[test]
    fn noted_auth_rejection_peeks_and_drains() {
        let _ = super::take_auth_rejection();
        assert!(!super::auth_rejection_noted());
        super::note_possible_auth_rejection("connection refused");
        assert!(!super::auth_rejection_noted());
        super::note_auth_rejection("typed".to_string());
        assert!(super::auth_rejection_noted());
        // First note wins; the drain clears the slot.
        super::note_auth_rejection("second".to_string());
        assert_eq!(super::take_auth_rejection().as_deref(), Some("typed"));
        assert!(!super::auth_rejection_noted());
    }
}
