use std::future::Future;
use std::path::Path;
use std::pin::Pin;

use uuid::Uuid;

use crate::diagnostics::{
    DiagnosticBundleRequest, DiagnosticManifest, DiagnosticPreview, DiagnosticSummary,
};
use crate::envelope::{ArtifactId, EntityRef, EventEnvelope, SourceKind};
use crate::error::CoreError;
use crate::pipeline::{
    AgentTransportMode, ArtifactManifest, BusMessage, BusPriority, ChatboardPost,
    EntityGraphSnapshot, ExtensionManifest, IocWatchlistProposal, OpenUiIr, TriageVerdict,
};
use crate::policy::{
    ActuatorKind, ApprovalRequest, ApprovalTicket, ContainmentIntent, ContainmentReceipt,
    HaltSignal, KillTriggerSource, SecurityProfile,
};

/// Object-safe boxed future alias keeping `ikshaka-core` free of runtime crate dependencies.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Port 1: Wire-isolated telemetry sensor or declarative connector stream.
pub trait TelemetrySource: Send + Sync {
    fn source_kind(&self) -> SourceKind;
    fn source_instance(&self) -> &str;
    fn poll_batch(&self, max_events: usize)
    -> BoxFuture<'_, Result<Vec<EventEnvelope>, CoreError>>;
    fn health_status(&self) -> BoxFuture<'_, Result<bool, CoreError>>;
}

/// Port 2: Bounded multi-priority internal event bus with shedding and durable outbox.
pub trait EventBus: Send + Sync {
    fn publish(&self, msg: BusMessage) -> BoxFuture<'_, Result<(), CoreError>>;
    fn recv(&self) -> BoxFuture<'_, Result<Option<BusMessage>, CoreError>>;
    fn telemetry_shed_count(&self) -> u64;
}

/// Port 3: Bounded sliding-window graph clusterer and anomaly scorer.
pub trait EntityGraphEngine: Send + Sync {
    fn ingest_event(&self, event: &EventEnvelope) -> BoxFuture<'_, Result<(), CoreError>>;
    fn snapshot(
        &self,
        root_entity: Option<&EntityRef>,
        max_nodes: usize,
    ) -> BoxFuture<'_, Result<EntityGraphSnapshot, CoreError>>;
}

/// Port 4: Pure-Rust BYO `POST /v1/systemone` Stage 1 non-autoregressive classifier.
pub trait System1Classifier: Send + Sync {
    fn classify<'a>(
        &'a self,
        snapshot: &'a EntityGraphSnapshot,
        events: &'a [EventEnvelope],
    ) -> BoxFuture<'a, Result<TriageVerdict, CoreError>>;
    fn is_degraded(&self) -> bool;
}

/// Port 5: 3-transport BYO Stage 2 runtime host (`LocalSandbox`, `HardenedContainer`, `RemoteSshMtls`).
pub trait AgentTransport: Send + Sync {
    fn mode(&self) -> AgentTransportMode;
    fn open_session<'a>(
        &'a self,
        session_id: &'a str,
    ) -> BoxFuture<'a, Result<Box<dyn DeepAgentSession>, CoreError>>;
}

/// Port 6: Runtime-agnostic Stage 2 deep investigation session (`hermes acp` etc.).
pub trait DeepAgentSession: Send + Sync {
    fn session_id(&self) -> &str;
    fn send_prompt<'a>(
        &'a self,
        prompt: &'a str,
        artifact_refs: &'a [ArtifactId],
    ) -> BoxFuture<'a, Result<String, CoreError>>;
    fn terminate(&self) -> BoxFuture<'_, Result<(), CoreError>>;
}

/// Port 7: Isolated dynamic tool, MCP server, and skill lifecycle outside Ikshaka core.
pub trait ExtensionManager: Send + Sync {
    fn quarantine<'a>(
        &'a self,
        manifest: ExtensionManifest,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<ExtensionManifest, CoreError>>;
    fn inspect<'a>(
        &'a self,
        extension_id: &'a str,
    ) -> BoxFuture<'a, Result<ExtensionManifest, CoreError>>;
    fn install_pinned<'a>(
        &'a self,
        extension_id: &'a str,
        ticket: &'a ApprovalTicket,
    ) -> BoxFuture<'a, Result<ExtensionManifest, CoreError>>;
    fn rollback<'a>(
        &'a self,
        extension_id: &'a str,
    ) -> BoxFuture<'a, Result<ExtensionManifest, CoreError>>;
}

/// Port 8: Pluggable containment actuator enforcing healthcheck, apply, and rollback/compensation.
pub trait ContainmentActuator: Send + Sync {
    fn actuator_kind(&self) -> ActuatorKind;
    fn dry_run_healthcheck<'a>(
        &'a self,
        intent: &'a ContainmentIntent,
    ) -> BoxFuture<'a, Result<ContainmentReceipt, CoreError>>;
    fn apply<'a>(
        &'a self,
        intent: &'a ContainmentIntent,
        ticket: Option<&'a ApprovalTicket>,
    ) -> BoxFuture<'a, Result<ContainmentReceipt, CoreError>>;
    fn rollback_or_compensate<'a>(
        &'a self,
        receipt: &'a ContainmentReceipt,
    ) -> BoxFuture<'a, Result<ContainmentReceipt, CoreError>>;
}

/// Port 9: Shared Stage 1-2 RSS threat-intel and asymmetric watchlist hub.
pub trait ChatboardHub: Send + Sync {
    fn post(&self, post: ChatboardPost) -> BoxFuture<'_, Result<Uuid, CoreError>>;
    fn search<'a>(
        &'a self,
        query: &'a str,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<ChatboardPost>, CoreError>>;
    fn propose_ioc_watchlist<'a>(
        &'a self,
        proposal: IocWatchlistProposal,
        ticket: Option<&'a ApprovalTicket>,
    ) -> BoxFuture<'a, Result<(), CoreError>>;
}

/// Port 10: Independent Rust policy gate binding approvals to exact parameters.
pub trait ApprovalGate: Send + Sync {
    fn active_profile(&self) -> SecurityProfile;
    fn evaluate<'a>(
        &'a self,
        request: &'a ApprovalRequest,
    ) -> BoxFuture<'a, Result<Option<ApprovalTicket>, CoreError>>;
    fn verify_ticket<'a>(
        &'a self,
        request: &'a ApprovalRequest,
        ticket: &'a ApprovalTicket,
    ) -> BoxFuture<'a, Result<(), CoreError>>;
    fn revoke_ticket(&self, ticket_id: Uuid) -> BoxFuture<'_, Result<(), CoreError>>;
}

/// Port 11: Lock-free `AtomicBool` human override halting autonomous containment and agent turns.
pub trait KillSwitch: Send + Sync {
    fn is_tripped(&self) -> bool;
    fn trigger(
        &self,
        source: KillTriggerSource,
        operator_id: Option<String>,
        reason: String,
    ) -> HaltSignal;
    fn reset(&self, operator_id: &str) -> Result<(), CoreError>;
    fn last_signal(&self) -> Option<HaltSignal>;
}

/// Port 12: Modular OpenUI parser -> IR -> Effect policy filter boundary.
pub trait OpenUiPipeline: Send + Sync {
    fn parse_and_evaluate(&self, openui_text: &str) -> Result<OpenUiIr, CoreError>;
    fn filter_effects(
        &self,
        ir: &mut OpenUiIr,
        profile: SecurityProfile,
    ) -> Result<Vec<ApprovalRequest>, CoreError>;
}

/// Port 13: Pure-Rust multimodal artifact inspection and bounded keyframe extraction.
pub trait MediaAnalyzer: Send + Sync {
    fn analyze<'a>(
        &'a self,
        filename_hint: Option<&'a str>,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<ArtifactManifest, CoreError>>;
}

/// Port 14: Immutable content-addressed write-once `zstd` + `sha256` artifact vault.
pub trait ArtifactVault: Send + Sync {
    fn store<'a>(
        &'a self,
        data: &'a [u8],
        priority: BusPriority,
    ) -> BoxFuture<'a, Result<ArtifactId, CoreError>>;
    fn load<'a>(&'a self, id: &'a ArtifactId) -> BoxFuture<'a, Result<Vec<u8>, CoreError>>;
    fn exists<'a>(&'a self, id: &'a ArtifactId) -> BoxFuture<'a, Result<bool, CoreError>>;
}

/// Port 15: Offline R3 diagnostic bundle preview, scrubber, and symlink-safe archive exporter.
pub trait DiagnosticExporter: Send + Sync {
    fn build_preview(
        &self,
        request: &DiagnosticBundleRequest,
        summary: &DiagnosticSummary,
        verbose_logs: &[String],
    ) -> Result<DiagnosticPreview, CoreError>;
    fn export_bundle(
        &self,
        preview: &DiagnosticPreview,
        output_path: &Path,
    ) -> Result<DiagnosticManifest, CoreError>;
}
