use std::collections::BTreeMap;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::envelope::ArtifactId;
use crate::error::CoreError;
use crate::hash::{canonical_json_sha256, require_non_empty};

const NON_HUMAN_CALLER_PREFIXES: &[&str] = &[
    "stage1",
    "stage2",
    "hermes",
    "agent",
    "system",
    "daemon",
    "ikshakad",
    "policy",
    "bot",
    "mcp",
    "auto",
    "autonomous",
    "llm",
    "model",
    "cron",
    "skill",
    "rss",
    "extension",
    "ai",
];

/// Validates that an operator identifier represents a human operator rather than an automated agent.
pub fn validate_human_operator_id(operator_id: &str) -> Result<(), CoreError> {
    let trimmed = operator_id.trim();
    if trimmed.is_empty() {
        return Err(CoreError::Validation {
            field: "operator_id".to_owned(),
            reason: "human operator_id must not be empty".to_owned(),
        });
    }
    let lower = trimmed.to_ascii_lowercase();
    for prefix in NON_HUMAN_CALLER_PREFIXES {
        if lower == *prefix
            || lower.strip_prefix(prefix).is_some_and(|rest| {
                rest.starts_with(|c: char| {
                    matches!(c, '-' | '_' | ':' | '/' | '.') || c.is_whitespace() || c.is_control()
                })
            })
        {
            return Err(CoreError::PolicyViolation {
                rule: "kill_switch.human_caller_required".to_owned(),
                reason: format!("non-human caller `{trimmed}` cannot authorize or reset policy"),
            });
        }
    }
    if operator_id
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(CoreError::Validation {
            field: "operator_id".to_owned(),
            reason: "human operator_id must not contain control or whitespace characters"
                .to_owned(),
        });
    }
    Ok(())
}

/// Deployment topology controlling outbound Hybrid cloud egress gates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentTopology {
    OnPremAirGapped,
    HybridEdgeCloud,
}

/// Operator-selectable security profile governing read, reversible containment, and high-blast gates.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityProfile {
    Strict,
    #[default]
    Balanced,
    Flexible,
}

/// Blast radius tier evaluated by `ApprovalGate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlastRadiusTier {
    ReadOnly,
    LowReversible,
    HighImpact,
    FleetWide,
}

/// Authorization scope granted by a human-signed `ApprovalTicket`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalScope {
    AllowOnce,
    AllowScopedSession { ttl_secs: u64 },
}

/// Immutable Rust-grounded approval request presented to Stage 3 operators.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub request_id: Uuid,
    pub operation_kind: String,
    pub canonical_arguments: serde_json::Value,
    pub canonical_arguments_digest: String,
    pub target: String,
    pub session_id: String,
    pub artifact_sha256: Option<ArtifactId>,
    pub blast_radius: BlastRadiusTier,
    pub rollback_plan: String,
    pub active_profile: SecurityProfile,
    /// Quarantined agent rationale kept strictly separate from Rust ground-truth fields.
    pub untrusted_rationale: Option<String>,
    pub requested_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl ApprovalRequest {
    /// Builds a validated `ApprovalRequest` and computes its canonical arguments digest.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        operation_kind: impl Into<String>,
        canonical_arguments: serde_json::Value,
        target: impl Into<String>,
        session_id: impl Into<String>,
        blast_radius: BlastRadiusTier,
        rollback_plan: impl Into<String>,
        active_profile: SecurityProfile,
        requested_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Result<Self, CoreError> {
        let operation_kind = operation_kind.into();
        let target = target.into();
        let session_id = session_id.into();
        let rollback_plan = rollback_plan.into();

        require_non_empty("operation_kind", &operation_kind)?;
        require_non_empty("target", &target)?;
        require_non_empty("session_id", &session_id)?;
        require_non_empty("rollback_plan", &rollback_plan)?;

        if expires_at < requested_at {
            return Err(CoreError::Validation {
                field: "expires_at".to_owned(),
                reason: "expiry must not precede requested_at".to_owned(),
            });
        }

        let canonical_arguments_digest = canonical_json_sha256(&canonical_arguments)?;
        Ok(Self {
            request_id: Uuid::now_v7(),
            operation_kind,
            canonical_arguments,
            canonical_arguments_digest,
            target,
            session_id,
            artifact_sha256: None,
            blast_radius,
            rollback_plan,
            active_profile,
            untrusted_rationale: None,
            requested_at,
            expires_at,
        })
    }
}

fn verify_request_arguments_digest(request: &ApprovalRequest) -> Result<(), CoreError> {
    let expected = canonical_json_sha256(&request.canonical_arguments)?;
    if request.canonical_arguments_digest != expected {
        return Err(CoreError::IntegrityMismatch {
            expected,
            actual: request.canonical_arguments_digest.clone(),
        });
    }
    Ok(())
}

/// Cryptographically bound human approval ticket tied to exact execution parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalTicket {
    pub ticket_id: Uuid,
    pub request_id: Uuid,
    pub operation_kind: String,
    pub canonical_arguments_digest: String,
    pub target: String,
    pub session_id: String,
    #[serde(default)]
    pub artifact_sha256: Option<ArtifactId>,
    pub scope: ApprovalScope,
    pub expiry_utc: DateTime<Utc>,
    pub operator_id: String,
    pub issued_at: DateTime<Utc>,
    pub revoked: bool,
    pub binding_sha256: String,
}

impl ApprovalTicket {
    /// Issues a ticket cryptographically bound to `(ticket_id, request_id, op, args_digest,
    /// target, session, artifact_sha256, scope, expiry, operator, issued_at)`.
    pub fn issue(
        request: &ApprovalRequest,
        scope: ApprovalScope,
        expiry_utc: DateTime<Utc>,
        operator_id: impl Into<String>,
        issued_at: DateTime<Utc>,
    ) -> Result<Self, CoreError> {
        let operator_id = operator_id.into();
        require_non_empty("operator_id", &operator_id)?;
        if issued_at > request.expires_at {
            return Err(CoreError::ApprovalExpired);
        }
        if expiry_utc < issued_at {
            return Err(CoreError::Validation {
                field: "expiry_utc".to_owned(),
                reason: "expiry_utc must not precede issued_at".to_owned(),
            });
        }
        verify_request_arguments_digest(request)?;

        let ticket_id = Uuid::now_v7();
        let binding_sha256 = Self::compute_binding_sha256(
            ticket_id,
            request.request_id,
            &request.operation_kind,
            &request.canonical_arguments_digest,
            &request.target,
            &request.session_id,
            request.artifact_sha256.as_ref().map(ArtifactId::as_str),
            scope,
            expiry_utc,
            &operator_id,
            issued_at,
        )?;

        Ok(Self {
            ticket_id,
            request_id: request.request_id,
            operation_kind: request.operation_kind.clone(),
            canonical_arguments_digest: request.canonical_arguments_digest.clone(),
            target: request.target.clone(),
            session_id: request.session_id.clone(),
            artifact_sha256: request.artifact_sha256.clone(),
            scope,
            expiry_utc,
            operator_id,
            issued_at,
            revoked: false,
            binding_sha256,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn compute_binding_sha256(
        ticket_id: Uuid,
        request_id: Uuid,
        operation_kind: &str,
        canonical_arguments_digest: &str,
        target: &str,
        session_id: &str,
        artifact_sha256: Option<&str>,
        scope: ApprovalScope,
        expiry_utc: DateTime<Utc>,
        operator_id: &str,
        issued_at: DateTime<Utc>,
    ) -> Result<String, CoreError> {
        let expiry_str = expiry_utc.to_rfc3339_opts(SecondsFormat::Nanos, true);
        let issued_str = issued_at.to_rfc3339_opts(SecondsFormat::Nanos, true);
        canonical_json_sha256(&(
            ticket_id.to_string(),
            request_id.to_string(),
            operation_kind,
            canonical_arguments_digest,
            target,
            session_id,
            artifact_sha256,
            scope,
            expiry_str,
            operator_id,
            issued_str,
        ))
    }

    /// Recomputes and verifies `binding_sha256` against the ticket's bound fields.
    pub fn verify_integrity(&self) -> Result<(), CoreError> {
        let expected = Self::compute_binding_sha256(
            self.ticket_id,
            self.request_id,
            &self.operation_kind,
            &self.canonical_arguments_digest,
            &self.target,
            &self.session_id,
            self.artifact_sha256.as_ref().map(ArtifactId::as_str),
            self.scope,
            self.expiry_utc,
            &self.operator_id,
            self.issued_at,
        )?;
        if self.binding_sha256 != expected {
            return Err(CoreError::IntegrityMismatch {
                expected,
                actual: self.binding_sha256.clone(),
            });
        }
        Ok(())
    }

    /// Fails closed on revocation, expiration, parameter drift, or binding digest tampering.
    pub fn verify_binding(
        &self,
        request: &ApprovalRequest,
        now: DateTime<Utc>,
    ) -> Result<(), CoreError> {
        if self.revoked {
            return Err(CoreError::ApprovalDenied {
                reason: "approval ticket has been revoked".to_owned(),
            });
        }
        if now > self.expiry_utc || now > request.expires_at {
            return Err(CoreError::ApprovalExpired);
        }

        for (field, ticket_val, req_val) in [
            (
                "operation_kind",
                self.operation_kind.as_str(),
                request.operation_kind.as_str(),
            ),
            (
                "canonical_arguments_digest",
                self.canonical_arguments_digest.as_str(),
                request.canonical_arguments_digest.as_str(),
            ),
            ("target", self.target.as_str(), request.target.as_str()),
            (
                "session_id",
                self.session_id.as_str(),
                request.session_id.as_str(),
            ),
        ] {
            if ticket_val != req_val {
                return Err(CoreError::TicketMismatch {
                    reason: format!("{field} mismatch"),
                });
            }
        }
        if self.artifact_sha256 != request.artifact_sha256 {
            return Err(CoreError::TicketMismatch {
                reason: "artifact_sha256 mismatch".to_owned(),
            });
        }

        verify_request_arguments_digest(request)?;
        self.verify_integrity()
    }
}

/// Origin of a `KillSwitch` assertion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillTriggerSource {
    HotkeyCtrlShiftK,
    HotkeyF12,
    HotkeyCtrlXCtrlK,
    CliCommand,
    TuiButton,
    PolicyCircuitBreaker,
}

/// Un-sheddable `P0` halt signal emitted when `KillSwitch` triggers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaltSignal {
    pub signal_id: Uuid,
    pub triggered_at: DateTime<Utc>,
    pub source: KillTriggerSource,
    pub operator_id: Option<String>,
    pub reason: String,
}

/// Built-in or pluggable external containment actuator kind.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActuatorKind {
    VelociraptorHunt,
    SuricataSocket,
    HostFirewall,
    ExternalWebhook,
    Custom(String),
}

/// Policy-cleared containment execution request routed through `ContainmentActuator`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainmentIntent {
    pub intent_id: Uuid,
    pub actuator_kind: ActuatorKind,
    pub operation_kind: String,
    pub target: String,
    pub ttl_secs: Option<u64>,
    pub rollback_token: String,
    #[serde(default)]
    pub parameters: BTreeMap<String, String>,
    pub ticket_id: Option<Uuid>,
}

/// Outcome of a `ContainmentActuator` healthcheck, application, or rollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentOutcome {
    DryRunPassed,
    DryRunFailed,
    Applied,
    RolledBack,
    AbortedByKillSwitch,
    Rejected,
}

/// Structured execution receipt emitted by `ContainmentActuator`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainmentReceipt {
    pub intent_id: Uuid,
    pub actuator_kind: ActuatorKind,
    pub target: String,
    pub outcome: ContainmentOutcome,
    pub rollback_token: String,
    pub executed_at: DateTime<Utc>,
    pub detail: String,
}
