use ikshaka_core::CoreError;
use thiserror::Error;

/// Canonical error taxonomy for `ikshaka-triage` Stage 1 validation, policy, and `/v1/systemone` calls.
#[derive(Debug, Error)]
pub enum TriageError {
    /// Endpoint profile, request, or input field failed validation.
    #[error("validation failed on `{field}`: {reason}")]
    Validation { field: String, reason: String },

    /// Serialized prompt exceeded the configured endpoint token budget.
    #[error(
        "estimated token count {estimated_tokens} exceeds limit {limit} for endpoint `{endpoint_kind}`"
    )]
    TokenBudgetExceeded {
        estimated_tokens: usize,
        limit: usize,
        endpoint_kind: String,
    },

    /// Requested System-1 primitive (`score`, `box`, etc.) is unsupported by the target endpoint.
    #[error("primitive `{primitive}` is not supported by endpoint `{endpoint_kind}`")]
    UnsupportedPrimitive {
        primitive: String,
        endpoint_kind: String,
    },

    /// `choice` question option count fell below 2 or exceeded the endpoint option limit.
    #[error(
        "choice option count {option_count} exceeds limit {max_options} for endpoint `{endpoint_kind}`"
    )]
    ChoiceOptionLimitExceeded {
        option_count: usize,
        max_options: usize,
        endpoint_kind: String,
    },

    /// Topology, egress, or Hybrid PII redaction policy blocked dispatch.
    #[error("policy violation ({rule}): {reason}")]
    PolicyViolation { rule: String, reason: String },

    /// HTTP, Unix domain socket, or TLS transport failure.
    #[error("transport error: {0}")]
    Transport(String),

    /// Remote `/v1/systemone` or `/v1/models` endpoint returned an error HTTP status.
    #[error("remote endpoint returned HTTP {status}: {body}")]
    RemoteStatus { status: u16, body: String },

    /// Remote `/v1/systemone` returned malformed JSON, missing answer, or NaN/invalid probabilities.
    #[error("invalid System-1 response: {0}")]
    InvalidResponse(String),

    /// Stage 1 circuit breaker is open (`System1Degraded`); autonomous containment suspended.
    #[error("System-1 circuit breaker open: {0}")]
    CircuitOpen(String),

    /// Propagated error from `ikshaka-core`, `ikshaka-bus`, `ikshaka-policy`, `ikshaka-storage`, or `ikshaka-graph`.
    #[error(transparent)]
    Core(#[from] CoreError),

    /// Local filesystem or socket I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<systemone_core::Error> for TriageError {
    fn from(err: systemone_core::Error) -> Self {
        Self::Validation {
            field: "systemone_request".to_owned(),
            reason: err.to_string(),
        }
    }
}

impl From<serde_json::Error> for TriageError {
    fn from(err: serde_json::Error) -> Self {
        Self::InvalidResponse(err.to_string())
    }
}

impl From<TriageError> for CoreError {
    fn from(err: TriageError) -> Self {
        match err {
            TriageError::Validation { field, reason } => Self::Validation { field, reason },
            TriageError::TokenBudgetExceeded {
                limit,
                endpoint_kind,
                ..
            } => Self::CapacityExceeded {
                resource: format!("system1_tokens:{endpoint_kind}"),
                limit,
            },
            TriageError::ChoiceOptionLimitExceeded {
                max_options,
                endpoint_kind,
                ..
            } => Self::CapacityExceeded {
                resource: format!("system1_choice_options:{endpoint_kind}"),
                limit: max_options,
            },
            TriageError::UnsupportedPrimitive {
                primitive,
                endpoint_kind,
            } => Self::Validation {
                field: "system1_primitive".to_owned(),
                reason: format!("`{primitive}` unsupported on `{endpoint_kind}`"),
            },
            TriageError::PolicyViolation { rule, reason } => Self::PolicyViolation { rule, reason },
            TriageError::Transport(msg) => Self::Transport(msg),
            TriageError::RemoteStatus { status, body } => {
                Self::BackendUnavailable(format!("HTTP {status}: {body}"))
            }
            TriageError::InvalidResponse(msg) => Self::Serialization(msg),
            TriageError::CircuitOpen(msg) => Self::BackendUnavailable(msg),
            TriageError::Core(core_err) => core_err,
            TriageError::Io(io_err) => Self::Transport(io_err.to_string()),
        }
    }
}
