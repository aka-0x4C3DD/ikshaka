#![forbid(unsafe_code)]
//! Pure domain schemas, invariants, and 15 hexagonal port contracts for Ikshaka.

mod diagnostics;
mod envelope;
mod error;
mod hash;
mod pipeline;
mod policy;
mod ports;

pub use diagnostics::{
    DiagnosticArchiveFormat, DiagnosticBundleRequest, DiagnosticFileEntry, DiagnosticManifest,
    DiagnosticPreview, DiagnosticSummary, GITHUB_BUG_REPORT_BASE_URL,
    MAX_DIAGNOSTIC_COMPRESSED_BYTES, MAX_DIAGNOSTIC_UNCOMPRESSED_BYTES, MAX_ISSUE_URL_BYTES,
    RedactionCounts,
};
pub use envelope::{
    ArtifactId, CLOCK_SKEW_WARN_SECS, EVENT_SCHEMA_VERSION_V1, EntityKind, EntityRef,
    EventEnvelope, EventEnvelopeInput, NetworkTuple, ProcessContext, QualityFlag, RedactionState,
    Severity, SourceKind,
};
pub use error::CoreError;
pub use hash::{canonical_json_sha256, sha256_hex};
pub use pipeline::{
    AgentTransportMode, ArtifactManifest, BusMessage, BusPayload, BusPriority, ChatboardPost,
    EntityGraphSnapshot, ExtensionKind, ExtensionManifest, ExtensionState, GraphEdge,
    IocWatchlistProposal, MediaKind, OpenUiComponentKind, OpenUiEffect, OpenUiIr, OpenUiNode,
    PostProvenance, TriageOutcome, TriageVerdict, WatchlistAction,
};
pub use policy::{
    ActuatorKind, ApprovalRequest, ApprovalScope, ApprovalTicket, BlastRadiusTier,
    ContainmentIntent, ContainmentOutcome, ContainmentReceipt, DeploymentTopology, HaltSignal,
    KillTriggerSource, SecurityProfile, validate_human_operator_id,
};
pub use ports::{
    AgentTransport, ApprovalGate, ArtifactVault, BoxFuture, ChatboardHub, ContainmentActuator,
    DeepAgentSession, DiagnosticExporter, EntityGraphEngine, EventBus, ExtensionManager,
    KillSwitch, MediaAnalyzer, OpenUiPipeline, System1Classifier, TelemetrySource,
};
