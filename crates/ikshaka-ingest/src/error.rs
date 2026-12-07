use ikshaka_core::CoreError;
use thiserror::Error;

/// Errors returned by `ikshaka-ingest` normalization, TLS, rate limiting, PCAP, and adapters.
#[derive(Debug, Error)]
pub enum IngestError {
    /// Input record or configuration failed validation.
    #[error("validation failed on `{field}`: {reason}")]
    Validation { field: String, reason: String },

    /// Inbound frame or log line exceeded its configured maximum byte budget.
    #[error("frame length {len} exceeds maximum {max} bytes")]
    FrameTooLarge { len: usize, max: usize },

    /// Per-source token bucket throttled inbound telemetry.
    #[error("rate limit exceeded for `{source_instance}`")]
    RateLimited { source_instance: String },

    /// TLS certificate/key parsing, PKI generation, or mTLS configuration failed.
    #[error("TLS/PKI error: {0}")]
    Tls(String),

    /// Classic PCAP encoding/decoding or packet checksum validation failed.
    #[error("PCAP error: {0}")]
    Pcap(String),

    /// Declarative connector profile or inbound payload parsing failed.
    #[error("connector error: {0}")]
    Connector(String),

    /// Propagated error from `ikshaka-core`, `ikshaka-bus`, `ikshaka-storage`, or `ikshaka-policy`.
    #[error(transparent)]
    Core(#[from] CoreError),

    /// Filesystem or network I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<IngestError> for CoreError {
    fn from(err: IngestError) -> Self {
        match err {
            IngestError::Validation { field, reason } => Self::Validation { field, reason },
            IngestError::FrameTooLarge { len: _, max } => Self::CapacityExceeded {
                resource: "ingest_frame_bytes".to_owned(),
                limit: max,
            },
            IngestError::RateLimited { source_instance } => Self::PolicyViolation {
                rule: "ingest.rate_limit".to_owned(),
                reason: format!("rate limit exceeded for `{source_instance}`"),
            },
            IngestError::Tls(msg) => Self::Transport(format!("tls: {msg}")),
            IngestError::Pcap(msg) | IngestError::Connector(msg) => Self::Validation {
                field: "ingest_payload".to_owned(),
                reason: msg,
            },
            IngestError::Core(core_err) => core_err,
            IngestError::Io(io_err) => Self::Transport(io_err.to_string()),
        }
    }
}
