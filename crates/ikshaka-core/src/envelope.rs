use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::{Uuid, Version};

use crate::error::CoreError;
use crate::hash::{canonical_json_sha256, require_non_empty, sha256_hex, validate_unit_score};

/// Current canonical event envelope schema version.
pub const EVENT_SCHEMA_VERSION_V1: u16 = 1;

/// Clock skew threshold beyond which `clock_skew_warn` is added automatically.
pub const CLOCK_SKEW_WARN_SECS: i64 = 5;

/// Validated content-addressed artifact handle (`sha256:<64 lowercase hex>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactId(String);

impl ArtifactId {
    /// Parses and normalizes a `sha256:<64hex>` identifier, rejecting malformed inputs.
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        let Some(hex_part) = raw.strip_prefix("sha256:") else {
            return Err(CoreError::Validation {
                field: "artifact_id".to_owned(),
                reason: "must start with `sha256:`".to_owned(),
            });
        };
        if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CoreError::Validation {
                field: "artifact_id".to_owned(),
                reason: "digest must be exactly 64 hex characters".to_owned(),
            });
        }
        Ok(Self(format!("sha256:{}", hex_part.to_ascii_lowercase())))
    }

    /// Computes a content-addressed `ArtifactId` from raw payload bytes.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(format!("sha256:{}", sha256_hex(bytes)))
    }

    /// Returns the full `sha256:<64hex>` string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the 64-character lowercase SHA-256 hex digest without prefix.
    pub fn hex_digest(&self) -> &str {
        &self.0["sha256:".len()..]
    }
}

impl fmt::Display for ArtifactId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for ArtifactId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ArtifactId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Origin sensor or declarative collector adapter kind.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    Velociraptor,
    Suricata,
    Zeek,
    Otel,
    Syslog,
    Jsonl,
    Webhook,
    Ocsf,
    Custom,
}

/// Unified 5-tier event severity mapped from source priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Typed `EntityGraph` vertex categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityKind {
    Host,
    Ip,
    Domain,
    Process,
    User,
    FileHash,
    Rule,
}

/// Typed graph vertex attached to an `EventEnvelope`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EntityRef {
    pub kind: EntityKind,
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
}

/// Normalized 5-tuple and flow correlation metadata.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NetworkTuple {
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub proto: String,
    pub flow_id: Option<String>,
}

/// Normalized endpoint process context metadata.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessContext {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub exe: String,
    pub cmdline: Option<String>,
    pub uid: Option<u32>,
    pub sha256: Option<String>,
}

/// Indicates whether an event remains local or passed Hybrid PII/secret scrubbing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionState {
    RawLocal,
    PiiScrubbed,
}

/// Quality annotations applied during ingestion normalization without dropping events.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualityFlag {
    ClockSkewWarn,
}

/// Input payload used to construct a canonical, integrity-sealed `EventEnvelope` v1.
#[derive(Debug, Clone, PartialEq)]
pub struct EventEnvelopeInput {
    pub ingest_ts: DateTime<Utc>,
    pub source_ts: DateTime<Utc>,
    pub source_kind: SourceKind,
    pub source_instance: String,
    pub host_id: Option<String>,
    pub tenant_scope: String,
    pub severity: Severity,
    pub confidence: f64,
    pub entities: Vec<EntityRef>,
    pub network_tuple: Option<NetworkTuple>,
    pub process_ctx: Option<ProcessContext>,
    pub mitre_tactics: Vec<String>,
    pub raw_ref: Option<ArtifactId>,
    pub trace_id: Option<String>,
    pub span_id: Option<String>,
    pub redaction_state: RedactionState,
}

/// Canonical normalized security event (`EventEnvelope` v1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventEnvelope {
    pub event_id: Uuid,
    pub schema_version: u16,
    pub ingest_ts: DateTime<Utc>,
    pub source_ts: DateTime<Utc>,
    #[serde(default)]
    pub quality_flags: Vec<QualityFlag>,
    pub source_kind: SourceKind,
    pub source_instance: String,
    pub host_id: Option<String>,
    pub tenant_scope: String,
    pub severity: Severity,
    pub confidence: f64,
    pub entities: Vec<EntityRef>,
    pub network_tuple: Option<NetworkTuple>,
    pub process_ctx: Option<ProcessContext>,
    #[serde(default)]
    pub mitre_tactics: Vec<String>,
    pub raw_ref: Option<ArtifactId>,
    pub trace_id: Option<String>,
    pub span_id: Option<String>,
    pub redaction_state: RedactionState,
    pub integrity_sha256: String,
}

#[derive(Serialize)]
struct CanonicalEventEnvelopePayload<'a> {
    event_id: Uuid,
    schema_version: u16,
    ingest_ts: DateTime<Utc>,
    source_ts: DateTime<Utc>,
    quality_flags: &'a [QualityFlag],
    source_kind: &'a SourceKind,
    source_instance: &'a str,
    host_id: &'a Option<String>,
    tenant_scope: &'a str,
    severity: Severity,
    confidence: f64,
    entities: &'a [EntityRef],
    network_tuple: &'a Option<NetworkTuple>,
    process_ctx: &'a Option<ProcessContext>,
    mitre_tactics: &'a [String],
    raw_ref: &'a Option<ArtifactId>,
    trace_id: &'a Option<String>,
    span_id: &'a Option<String>,
    redaction_state: RedactionState,
}

impl EventEnvelope {
    /// Normalizes, validates, flags >5s clock skew, and seals an `EventEnvelope` v1.
    pub fn new(input: EventEnvelopeInput) -> Result<Self, CoreError> {
        require_non_empty("source_instance", &input.source_instance)?;
        require_non_empty("tenant_scope", &input.tenant_scope)?;
        let confidence = validate_unit_score("confidence", input.confidence)?;

        let mut quality_flags = Vec::new();
        if (input.ingest_ts - input.source_ts).abs() > TimeDelta::seconds(CLOCK_SKEW_WARN_SECS) {
            quality_flags.push(QualityFlag::ClockSkewWarn);
        }

        let mut envelope = Self {
            event_id: Uuid::now_v7(),
            schema_version: EVENT_SCHEMA_VERSION_V1,
            ingest_ts: input.ingest_ts,
            source_ts: input.source_ts,
            quality_flags,
            source_kind: input.source_kind,
            source_instance: input.source_instance,
            host_id: input.host_id,
            tenant_scope: input.tenant_scope,
            severity: input.severity,
            confidence,
            entities: input.entities,
            network_tuple: input.network_tuple,
            process_ctx: input.process_ctx,
            mitre_tactics: input.mitre_tactics,
            raw_ref: input.raw_ref,
            trace_id: input.trace_id,
            span_id: input.span_id,
            redaction_state: input.redaction_state,
            integrity_sha256: String::new(),
        };
        envelope.recompute_integrity()?;
        Ok(envelope)
    }

    /// Computes canonical SHA-256 digest over all envelope fields excluding `integrity_sha256`.
    pub fn compute_integrity_sha256(&self) -> Result<String, CoreError> {
        let confidence = validate_unit_score("confidence", self.confidence)?;
        let payload = CanonicalEventEnvelopePayload {
            event_id: self.event_id,
            schema_version: self.schema_version,
            ingest_ts: self.ingest_ts,
            source_ts: self.source_ts,
            quality_flags: &self.quality_flags,
            source_kind: &self.source_kind,
            source_instance: &self.source_instance,
            host_id: &self.host_id,
            tenant_scope: &self.tenant_scope,
            severity: self.severity,
            confidence,
            entities: &self.entities,
            network_tuple: &self.network_tuple,
            process_ctx: &self.process_ctx,
            mitre_tactics: &self.mitre_tactics,
            raw_ref: &self.raw_ref,
            trace_id: &self.trace_id,
            span_id: &self.span_id,
            redaction_state: self.redaction_state,
        };
        canonical_json_sha256(&payload)
    }

    /// Recomputes and stores `integrity_sha256` after an authorized normalization/redaction step.
    pub fn recompute_integrity(&mut self) -> Result<(), CoreError> {
        self.confidence = validate_unit_score("confidence", self.confidence)?;
        self.integrity_sha256 = self.compute_integrity_sha256()?;
        Ok(())
    }

    /// Validates schema invariants and verifies `integrity_sha256` against canonical payload.
    pub fn verify_integrity(&self) -> Result<(), CoreError> {
        if self.schema_version != EVENT_SCHEMA_VERSION_V1 {
            return Err(CoreError::Validation {
                field: "schema_version".to_owned(),
                reason: format!(
                    "expected {EVENT_SCHEMA_VERSION_V1}, got {}",
                    self.schema_version
                ),
            });
        }
        if self.event_id.get_version() != Some(Version::SortRand) {
            return Err(CoreError::Validation {
                field: "event_id".to_owned(),
                reason: "must be UUIDv7".to_owned(),
            });
        }
        require_non_empty("source_instance", &self.source_instance)?;
        require_non_empty("tenant_scope", &self.tenant_scope)?;

        let expected = self.compute_integrity_sha256()?;
        if self.integrity_sha256 != expected {
            return Err(CoreError::IntegrityMismatch {
                expected,
                actual: self.integrity_sha256.clone(),
            });
        }
        Ok(())
    }
}
