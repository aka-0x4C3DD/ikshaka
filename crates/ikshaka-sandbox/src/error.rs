use ikshaka_core::CoreError;
use thiserror::Error;

/// Canonical error taxonomy for `ikshaka-sandbox` OS and container boundary enforcement.
#[derive(Debug, Error)]
pub enum SandboxError {
    /// Sandbox configuration or mount/env specification failed validation.
    #[error("validation failed on `{field}`: {reason}")]
    Validation { field: String, reason: String },

    /// Security boundary or hardening invariant blocked launch or execution.
    #[error("policy violation ({rule}): {reason}")]
    PolicyViolation { rule: String, reason: String },

    /// Required OS sandbox or container runtime binary is unavailable.
    #[error("sandbox runtime `{runtime}` unavailable: {detail}")]
    RuntimeUnavailable { runtime: String, detail: String },

    /// Sandboxed child or container exited abnormally or failed setup.
    #[error("sandbox process failed (exit={exit_code:?}): {detail}")]
    ProcessFailed {
        exit_code: Option<i32>,
        detail: String,
    },

    /// Sandboxed execution exceeded its wall-clock timeout cap.
    #[error("sandbox `{operation}` timed out after {timeout_secs}s")]
    Timeout {
        operation: String,
        timeout_secs: u64,
    },

    /// Propagated error from `ikshaka-core` or `ikshaka-policy`.
    #[error(transparent)]
    Core(#[from] CoreError),

    /// Filesystem or process I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<SandboxError> for CoreError {
    fn from(err: SandboxError) -> Self {
        match err {
            SandboxError::Validation { field, reason } => Self::Validation { field, reason },
            SandboxError::PolicyViolation { rule, reason } => {
                Self::PolicyViolation { rule, reason }
            }
            SandboxError::RuntimeUnavailable { runtime, detail } => {
                Self::BackendUnavailable(format!("sandbox runtime `{runtime}`: {detail}"))
            }
            SandboxError::ProcessFailed { exit_code, detail } => {
                Self::Transport(format!("sandbox process failed ({exit_code:?}): {detail}"))
            }
            SandboxError::Timeout {
                operation,
                timeout_secs,
            } => Self::Transport(format!(
                "sandbox `{operation}` timed out after {timeout_secs}s"
            )),
            SandboxError::Core(core_err) => core_err,
            SandboxError::Io(io_err) => Self::Transport(io_err.to_string()),
        }
    }
}
