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
use crate::observer::BudgetError;
use crate::queue::QueueError;
use crate::review_queue::ReviewQueueError;
use crate::worker::WorkerError;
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
