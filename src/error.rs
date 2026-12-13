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

use crate::http::HttpError;
use crate::queue::QueueError;
use crate::review_queue::ReviewQueueError;
use crate::sources::SourceError;
use geectl::error::ErrorKind as GeectlErrorKind;
use geectl::error::GeectlError;

/// A queue-store failure converts into a review-queue failure
/// carrying the same message: the store save is the review queue's
/// save, so the conversion is the message, not a rewording.
impl From<QueueError> for ReviewQueueError {
    fn from(error: QueueError) -> Self {
        ReviewQueueError(error.0)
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

/// True when a geectl error is a rate-limit rejection: the
/// `RateLimited` kind, or the status recorded by [`http_to_geectl`]
/// for a 429 that crossed the `HttpError` → `GeectlError` hop as a
/// `ServerError` — the shape geectl's own transport uses
/// (`with_status`), so a caller can tell a 429 from any other
/// `ServerError` without parsing the context string.
pub(crate) fn is_rate_limited_geectl(e: &geectl::error::GeectlError) -> bool {
    e.kind() == GeectlErrorKind::RateLimited || e.status() == Some(429)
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
    // geectl also offers an API-key alternative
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
        // An auth rejection is never a skip.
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
        // malformed wire answer is a wrong response. Only the
        // recorded status (or the RateLimited kind) decides — the
        // context text never does.
        let transient =
            GeectlError::new(GeectlErrorKind::ServerError, "internal error").with_status(500);
        assert!(matches!(map_search_error(transient), SourceError::Down(_)));
        let rate_limited = GeectlError::new(GeectlErrorKind::RateLimited, "http status: 429");
        assert!(matches!(
            map_search_error(rate_limited),
            SourceError::Down(_)
        ));
        let rate_limited_status = GeectlError::new(
            GeectlErrorKind::ServerError,
            "https://api.opensuse.org/request returned 429",
        )
        .with_status(429);
        assert!(matches!(
            map_search_error(rate_limited_status),
            SourceError::Down(_)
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
