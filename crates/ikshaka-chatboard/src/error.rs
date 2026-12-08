use ikshaka_core::CoreError;
use thiserror::Error;

/// Canonical error taxonomy for `ikshaka-chatboard` RSS/Atom ingestion, FTS5 search,
/// Stage 1–2 collaboration, and asymmetric watchlist governance.
#[derive(Debug, Error)]
pub enum ChatboardError {
    /// Feed configuration, post content, or watchlist proposal failed validation.
    #[error("validation failed on `{field}`: {reason}")]
    Validation { field: String, reason: String },

    /// SSRF, egress topology, or asymmetric suppression policy blocked the operation.
    #[error("policy violation ({rule}): {reason}")]
    PolicyViolation { rule: String, reason: String },

    /// RSS/Atom/JSON Feed payload parsing failed.
    #[error("feed parse error: {0}")]
    FeedParse(String),

    /// HTTP/TLS feed fetch or socket transport failed.
    #[error("transport error: {0}")]
    Transport(String),

    /// Alert suppression or whitelisting requires an approved Stage 3 human `ApprovalTicket`.
    #[error("approval required: {0}")]
    ApprovalRequired(String),

    /// Watchlist tightening cardinality or feed byte limit exceeded.
    #[error("capacity exceeded for `{resource}` (limit: {limit})")]
    CapacityExceeded { resource: String, limit: usize },

    /// Propagated error from `ikshaka-core`, `ikshaka-bus`, `ikshaka-policy`, or `ikshaka-storage`.
    #[error(transparent)]
    Core(#[from] CoreError),

    /// Local filesystem or network I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<ChatboardError> for CoreError {
    fn from(err: ChatboardError) -> Self {
        match err {
            ChatboardError::Validation { field, reason } => Self::Validation { field, reason },
            ChatboardError::PolicyViolation { rule, reason } => {
                Self::PolicyViolation { rule, reason }
            }
            ChatboardError::FeedParse(msg) => Self::Serialization(msg),
            ChatboardError::Transport(msg) => Self::Transport(msg),
            ChatboardError::ApprovalRequired(reason) => Self::ApprovalDenied { reason },
            ChatboardError::CapacityExceeded { resource, limit } => {
                Self::CapacityExceeded { resource, limit }
            }
            ChatboardError::Core(core_err) => core_err,
            ChatboardError::Io(io_err) => Self::Transport(io_err.to_string()),
        }
    }
}
