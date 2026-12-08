use ikshaka_core::CoreError;
use thiserror::Error;

/// Canonical error taxonomy for `ikshaka-extensions` quarantine, inspection, pinning, and rollback.
#[derive(Debug, Error)]
pub enum ExtensionError {
    /// Extension descriptor, manifest, or dependency specification failed validation.
    #[error("validation failed on `{field}`: {reason}")]
    Validation { field: String, reason: String },

    /// Policy rule, symlink guard, or core-isolation boundary blocked the operation.
    #[error("policy violation ({rule}): {reason}")]
    PolicyViolation { rule: String, reason: String },

    /// Artifact or lockfile SHA-256 digest mismatch.
    #[error("integrity mismatch: expected `{expected}`, got `{actual}`")]
    IntegrityMismatch { expected: String, actual: String },

    /// Explicit human `ApprovalTicket` is required before installation or privilege grant.
    #[error("approval required for extension `{extension_id}`: {reason}")]
    ApprovalRequired {
        extension_id: String,
        reason: String,
    },

    /// Requested extension was not found in quarantine or pinned state.
    #[error("extension `{extension_id}` not found")]
    NotFound { extension_id: String },

    /// Sandbox execution error propagated during extension validation.
    #[error(transparent)]
    Sandbox(#[from] ikshaka_sandbox::SandboxError),

    /// Propagated error from `ikshaka-core`, `ikshaka-policy`, or `ikshaka-storage`.
    #[error(transparent)]
    Core(#[from] CoreError),

    /// Filesystem or archive I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<ExtensionError> for CoreError {
    fn from(err: ExtensionError) -> Self {
        match err {
            ExtensionError::Validation { field, reason } => Self::Validation { field, reason },
            ExtensionError::PolicyViolation { rule, reason } => {
                Self::PolicyViolation { rule, reason }
            }
            ExtensionError::IntegrityMismatch { expected, actual } => {
                Self::IntegrityMismatch { expected, actual }
            }
            ExtensionError::ApprovalRequired {
                extension_id,
                reason,
            } => Self::ApprovalDenied {
                reason: format!("extension `{extension_id}`: {reason}"),
            },
            ExtensionError::NotFound { extension_id } => Self::NotFound {
                entity: "extension".to_owned(),
                id: extension_id,
            },
            ExtensionError::Sandbox(sbx) => sbx.into(),
            ExtensionError::Core(core_err) => core_err,
            ExtensionError::Io(io_err) => Self::Storage(io_err.to_string()),
        }
    }
}
