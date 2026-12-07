use thiserror::Error;

/// Canonical error taxonomy shared across all 15 `ikshaka-core` ports.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CoreError {
    /// Input failed schema, range, or boundary validation.
    #[error("validation failed on `{field}`: {reason}")]
    Validation { field: String, reason: String },

    /// Tampering or digest mismatch detected during integrity verification.
    #[error("integrity mismatch: expected `{expected}`, got `{actual}`")]
    IntegrityMismatch { expected: String, actual: String },

    /// Approval request or ticket was explicitly denied or revoked.
    #[error("approval denied: {reason}")]
    ApprovalDenied { reason: String },

    /// Approval ticket exceeded its UTC expiry timestamp.
    #[error("approval ticket expired")]
    ApprovalExpired,

    /// Approval ticket binding did not match requested operation, args, target, or session.
    #[error("approval ticket binding mismatch: {reason}")]
    TicketMismatch { reason: String },

    /// Lock-free `KillSwitch` is asserted; dispatch and execution are halted.
    #[error("kill switch is active; operation aborted")]
    KillSwitchActive,

    /// Security profile, egress, SSRF, or policy boundary blocked the action.
    #[error("policy violation ({rule}): {reason}")]
    PolicyViolation { rule: String, reason: String },

    /// Bounded queue, archive, token window, or storage budget exceeded.
    #[error("capacity exceeded for `{resource}` (limit: {limit})")]
    CapacityExceeded { resource: String, limit: usize },

    /// Requested entity, artifact, ticket, or extension was not found.
    #[error("{entity} `{id}` not found")]
    NotFound { entity: String, id: String },

    /// State transition or concurrency conflict.
    #[error("conflict: {reason}")]
    Conflict { reason: String },

    /// Transport or wire-protocol failure.
    #[error("transport error: {0}")]
    Transport(String),

    /// Storage backend error.
    #[error("storage error: {0}")]
    Storage(String),

    /// External BYO backend or sensor is currently unavailable/degraded.
    #[error("backend unavailable: {0}")]
    BackendUnavailable(String),

    /// JSON serialization or deserialization failure.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// Unexpected internal error.
    #[error("internal error: {0}")]
    Internal(String),
}

impl From<serde_json::Error> for CoreError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}
