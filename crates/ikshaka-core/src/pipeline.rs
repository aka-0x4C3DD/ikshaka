use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::envelope::{ArtifactId, EntityKind, EntityRef, EventEnvelope};
use crate::policy::{ApprovalRequest, ApprovalTicket, HaltSignal};

/// Internal event bus priority tiers (`P0` never drop, `P1` spill, `P2` shed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BusPriority {
    P0,
    P1,
    P2,
}

/// Typed message variants routed over `EventBus`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BusPayload {
    Event(Box<EventEnvelope>),
    Escalation(TriageVerdict),
    ApprovalRequest(ApprovalRequest),
    ApprovalTicket(ApprovalTicket),
    Halt(HaltSignal),
    ChatboardPost(ChatboardPost),
    UiDelta(OpenUiIr),
    TelemetryShed { dropped_count: u64, reason: String },
}

/// Enveloped message on `ikshaka-bus`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BusMessage {
    pub id: Uuid,
    pub priority: BusPriority,
    pub timestamp: DateTime<Utc>,
    pub payload: BusPayload,
}

impl BusMessage {
    /// Creates a timestamped, UUIDv7-tagged bus message.
    pub fn new(priority: BusPriority, payload: BusPayload) -> Self {
        Self {
            id: Uuid::now_v7(),
            priority,
            timestamp: Utc::now(),
            payload,
        }
    }
}

/// Directed edge inside a sliding-window `EntityGraphSnapshot`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphEdge {
    pub from_id: String,
    pub to_id: String,
    pub relation: String,
    pub weight: f64,
    pub event_count: u64,
}

/// Bounded sliding-window entity neighborhood produced by `EntityGraphEngine`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntityGraphSnapshot {
    pub snapshot_id: Uuid,
    pub captured_at: DateTime<Utc>,
    pub window_secs: u64,
    pub root_entity: Option<EntityRef>,
    pub nodes: Vec<EntityRef>,
    pub edges: Vec<GraphEdge>,
    pub anomaly_score: f64,
    pub truncated: bool,
}

/// Stage 1 System-1 triage verdict outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageOutcome {
    Benign,
    ImmediateContainment,
    EscalateStage2,
    HumanReviewBacklog,
}

/// Verifiable verdict returned by `System1Classifier`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TriageVerdict {
    pub verdict_id: Uuid,
    pub event_ids: Vec<Uuid>,
    pub snapshot_id: Option<Uuid>,
    pub outcome: TriageOutcome,
    pub confidence: f64,
    pub model_id: String,
    pub calibrated: bool,
    pub prompt_sha256: String,
    #[serde(default)]
    pub rule_ids: Vec<String>,
    pub rationale: String,
    pub created_at: DateTime<Utc>,
}

/// Supported Stage 2 BYO agent transport connection modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentTransportMode {
    LocalSandbox,
    HardenedContainer,
    RemoteSshMtls,
}

impl AgentTransportMode {
    /// Returns `true` only when Ikshaka enforces OS/container isolation on the execution host.
    ///
    /// Remote SSH/mTLS enforces gateway authentication and MCP authorization only and
    /// explicitly never claims to sandbox the remote host OS itself.
    pub fn enforces_host_os_sandbox(self) -> bool {
        matches!(self, Self::LocalSandbox | Self::HardenedContainer)
    }
}

/// Kind of dynamic extension managed outside Ikshaka core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionKind {
    McpServer,
    Skill,
    Tool,
}

/// Lifecycle state of an extension managed by `ExtensionManager`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionState {
    Discovered,
    Previewed,
    Quarantined,
    Inspected,
    ApprovalPending,
    InstalledPinned,
    RolledBack,
    Purged,
}

/// Version-pinned extension descriptor audited by `ikshaka-extensions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub kind: ExtensionKind,
    pub source_url: Option<String>,
    pub artifact_sha256: ArtifactId,
    pub lockfile_sha256: Option<String>,
    #[serde(default)]
    pub declared_permissions: Vec<String>,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    pub state: ExtensionState,
    pub previous_version: Option<String>,
}

/// Immutable Rust-assigned provenance tag on `ChatboardPost`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostProvenance {
    Rss,
    Stage1,
    Stage2,
    Human,
}

/// Shared Stage 1-2 threat-intel and correlation entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatboardPost {
    pub post_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub provenance: PostProvenance,
    pub source_label: String,
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub iocs: Vec<String>,
    #[serde(default)]
    pub referenced_events: Vec<Uuid>,
}

/// Asymmetric watchlist mutation direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchlistAction {
    AddTightening,
    SuppressOrWhitelist,
}

/// Proposal submitted via Chatboard or `ikshaka-mcp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IocWatchlistProposal {
    pub proposal_id: Uuid,
    pub proposed_by: PostProvenance,
    pub action: WatchlistAction,
    pub indicator_kind: EntityKind,
    pub indicator_value: String,
    pub ttl_secs: u64,
    pub reason: String,
    pub approval_ticket_id: Option<Uuid>,
}

impl IocWatchlistProposal {
    /// Suppressing or whitelisting Stage 1 alerts always requires a Stage 3 human `ApprovalTicket`.
    pub fn requires_human_approval(&self) -> bool {
        matches!(self.action, WatchlistAction::SuppressOrWhitelist)
    }

    /// Canonical JSON payload hashed into an `ApprovalRequest`/`ApprovalTicket` for watchlist suppression.
    pub fn canonical_approval_arguments(&self) -> serde_json::Value {
        serde_json::json!({
            "action": self.action,
            "indicator_kind": self.indicator_kind,
            "indicator_value": self.indicator_value,
            "ttl_secs": self.ttl_secs,
        })
    }
}

/// Supported native terminal OpenUI SOC components (`design/README.md` §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenUiComponentKind {
    Stack,
    Grid,
    Header,
    Metric,
    Badge,
    AlertCard,
    Table,
    Timeline,
    EntityGraph,
    MediaPreview,
    MarkdownBlock,
    ApprovalPrompt,
    ChatboardEntry,
    ActionButton,
}

/// Platform-neutral OpenUI Intermediate Representation tree node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OpenUiNode {
    pub id: String,
    pub component: OpenUiComponentKind,
    #[serde(default)]
    pub props: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub children: Vec<OpenUiNode>,
}

/// Side-effect emitted by OpenUI evaluation before policy filtering.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenUiEffect {
    Fetch {
        target: String,
        query: String,
    },
    Mutation {
        operation: String,
        arguments: serde_json::Value,
        target: String,
    },
    Run {
        command: String,
        target: String,
    },
    OpenUrl {
        url: String,
    },
    Wake {
        target: String,
    },
}

/// Evaluated OpenUI Intermediate Representation passed to the Ratatui renderer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OpenUiIr {
    pub root: OpenUiNode,
    #[serde(default)]
    pub effects: Vec<OpenUiEffect>,
    pub fallback_text: Option<String>,
}

/// Classified multimodal artifact category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaKind {
    Text,
    Image,
    Video,
    Pcap,
    BinaryExecutable,
    Archive,
    Unknown,
}

/// Metadata manifest produced by `MediaAnalyzer` for a vaulted artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactManifest {
    pub artifact_id: ArtifactId,
    pub media_kind: MediaKind,
    pub mime_type: String,
    pub byte_len: u64,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    #[serde(default)]
    pub keyframe_refs: Vec<ArtifactId>,
    pub bounded_preview: Option<String>,
}
