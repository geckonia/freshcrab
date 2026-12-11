//! One shared error type for the crate's string-newtype errors.
//!
//! Each module keeps its own error newtype (`ConfigError`,
//! `QueueError`, ...) with its own `Display` prefix, but cross-layer
//! calls convert through `From` impls instead of formatting strings,
//! so the message survives and the receiving module's prefix applies.
//! `FreshcrabError` is the shared vocabulary: one value that can be
//! any module's error, with a matchable `kind()`, so a caller can
//! decide on the kind instead of re-deriving it from error text.

use crate::config::ConfigError;
use crate::cve::CveError;
use crate::discovery::DiscoveryError;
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
}
