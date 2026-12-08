use ikshaka_core::CoreError;
use thiserror::Error;

/// Canonical error taxonomy for `ikshaka-investigate` 3-transport BYO ACP sessions,
/// embedded `ikshaka-mcp` gateway, and SSRF-validated outbound HTTP proxy.
#[derive(Debug, Error)]
pub enum InvestigateError {
    /// Session configuration, transport settings, or ACP/MCP input failed validation.
    #[error("validation failed on `{field}`: {reason}")]
    Validation { field: String, reason: String },

    /// Security profile, egress SSRF check, or capability boundary blocked the call.
    #[error("policy violation ({rule}): {reason}")]
    PolicyViolation { rule: String, reason: String },

    /// Operation requires an exact-bound Stage 3 `ApprovalTicket`.
    #[error("approval required for `{operation}`: {reason}")]
    ApprovalRequired { operation: String, reason: String },

    /// Global lock-free `KillSwitch` is tripped; investigation turn aborted.
    #[error("kill switch is active; Stage 2 session halted")]
    KillSwitchActive,

    /// Transport connection, stdio stream, SSH tunnel, or mTLS failure.
    #[error("transport error: {0}")]
    Transport(String),

    /// ACP or MCP JSON-RPC wire protocol violation.
    #[error("protocol error: {0}")]
    Protocol(String),

    /// Investigation turn or tool gateway call exceeded its configured timeout.
    #[error("investigation `{operation}` timed out after {timeout_secs}s")]
    Timeout {
        operation: String,
        timeout_secs: u64,
    },

    /// Concurrent session semaphore or queue capacity exceeded.
    #[error("capacity exceeded for `{resource}` (limit: {limit})")]
    CapacityExceeded { resource: String, limit: usize },

    /// Propagated error from `ikshaka-sandbox`.
    #[error(transparent)]
    Sandbox(#[from] ikshaka_sandbox::SandboxError),

    /// Propagated error from `ikshaka-extensions`.
    #[error(transparent)]
    Extension(#[from] ikshaka_extensions::ExtensionError),

    /// Propagated error from `ikshaka-chatboard`.
    #[error(transparent)]
    Chatboard(#[from] ikshaka_chatboard::ChatboardError),

    /// Propagated error from `ikshaka-triage`.
    #[error(transparent)]
    Triage(#[from] ikshaka_triage::TriageError),

    /// Propagated error from `ikshaka-core`, `ikshaka-bus`, `ikshaka-policy`, or `ikshaka-storage`.
    #[error(transparent)]
    Core(#[from] CoreError),

    /// Local filesystem or network I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<InvestigateError> for CoreError {
    fn from(err: InvestigateError) -> Self {
        match err {
            InvestigateError::Validation { field, reason } => Self::Validation { field, reason },
            InvestigateError::PolicyViolation { rule, reason } => {
                Self::PolicyViolation { rule, reason }
            }
            InvestigateError::ApprovalRequired { operation, reason } => Self::ApprovalDenied {
                reason: format!("`{operation}`: {reason}"),
            },
            InvestigateError::KillSwitchActive => Self::KillSwitchActive,
            InvestigateError::Transport(msg) | InvestigateError::Protocol(msg) => {
                Self::Transport(msg)
            }
            InvestigateError::Timeout {
                operation,
                timeout_secs,
            } => Self::Transport(format!(
                "investigation `{operation}` timed out after {timeout_secs}s"
            )),
            InvestigateError::CapacityExceeded { resource, limit } => {
                Self::CapacityExceeded { resource, limit }
            }
            InvestigateError::Sandbox(e) => e.into(),
            InvestigateError::Extension(e) => e.into(),
            InvestigateError::Chatboard(e) => e.into(),
            InvestigateError::Triage(e) => e.into(),
            InvestigateError::Core(e) => e,
            InvestigateError::Io(e) => Self::Transport(e.to_string()),
        }
    }
}
