use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use ikshaka_core::{
    ArtifactId, ArtifactVault, BusMessage, BusPayload, BusPriority, EntityKind, EntityRef,
    EventBus, EventEnvelope, EventEnvelopeInput, NetworkTuple, ProcessContext, RedactionState,
    Severity, SourceKind,
};

use crate::error::IngestError;

/// Additional entity hints collected by an adapter before canonical deduplication.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EntityExtractionInput {
    pub domains: Vec<String>,
    pub users: Vec<String>,
    pub rule_ids: Vec<String>,
    pub file_hashes: Vec<String>,
    pub extra_entities: Vec<EntityRef>,
}

/// Adapter-level input prior to MITRE normalization, entity extraction, and `EventEnvelope` sealing.
#[derive(Debug, Clone, PartialEq)]
pub struct NormalizationInput {
    pub ingest_ts: DateTime<Utc>,
    pub source_ts: DateTime<Utc>,
    pub source_kind: SourceKind,
    pub source_instance: String,
    pub host_id: Option<String>,
    pub tenant_scope: String,
    pub severity: Severity,
    pub confidence: f64,
    pub network_tuple: Option<NetworkTuple>,
    pub process_ctx: Option<ProcessContext>,
    pub mitre_tactics: Vec<String>,
    pub extraction: EntityExtractionInput,
    pub raw_ref: Option<ArtifactId>,
    pub trace_id: Option<String>,
    pub span_id: Option<String>,
    pub redaction_state: RedactionState,
}

/// Maps unified `EventEnvelope` severity to `EventBus` priority tier (`P0`/`P1`/`P2`).
pub fn severity_to_bus_priority(severity: Severity) -> BusPriority {
    match severity {
        Severity::Critical | Severity::High => BusPriority::P0,
        Severity::Medium => BusPriority::P1,
        Severity::Low | Severity::Info => BusPriority::P2,
    }
}

/// Parses common textual or numeric severity labels into unified `Severity`.
pub fn parse_severity(raw: &str) -> Option<Severity> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "critical" | "crit" | "emerg" | "emergency" | "alert" => Some(Severity::Critical),
        "high" | "err" | "error" | "1" => Some(Severity::High),
        "medium" | "med" | "warn" | "warning" | "2" => Some(Severity::Medium),
        "low" | "notice" | "3" => Some(Severity::Low),
        "info" | "informational" | "debug" | "trace" | "0" | "4" => Some(Severity::Info),
        _ => None,
    }
}

/// Normalizes MITRE ATT&CK tactic IDs, tactic names, and technique IDs, deduplicating in order.
pub fn normalize_mitre_tactics(raw_items: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in raw_items {
        if let Some(norm) = normalize_single_mitre(raw)
            && seen.insert(norm.clone())
        {
            out.push(norm);
        }
    }
    out
}

fn normalize_single_mitre(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let lower = trimmed.to_ascii_lowercase();
    let stripped = lower
        .strip_prefix("attack.")
        .or_else(|| lower.strip_prefix("mitre_"))
        .or_else(|| lower.strip_prefix("mitre-"))
        .unwrap_or(&lower)
        .trim();

    if let Some(tech) = parse_technique_id(stripped) {
        return Some(tech);
    }

    let slug = stripped.replace(['_', ' '], "-");
    let canonical = match slug.as_str() {
        "ta0043" | "reconnaissance" => "reconnaissance",
        "ta0042" | "resource-development" => "resource-development",
        "ta0001" | "initial-access" => "initial-access",
        "ta0002" | "execution" => "execution",
        "ta0003" | "persistence" => "persistence",
        "ta0004" | "privilege-escalation" => "privilege-escalation",
        "ta0005" | "defense-evasion" => "defense-evasion",
        "ta0006" | "credential-access" => "credential-access",
        "ta0007" | "discovery" => "discovery",
        "ta0008" | "lateral-movement" => "lateral-movement",
        "ta0009" | "collection" => "collection",
        "ta0011" | "command-and-control" | "c2" => "command-and-control",
        "ta0010" | "exfiltration" => "exfiltration",
        "ta0040" | "impact" => "impact",
        _ => return None,
    };
    Some(canonical.to_owned())
}

fn parse_technique_id(candidate: &str) -> Option<String> {
    let rest = candidate.strip_prefix('t')?;
    let (major, minor) = match rest.split_once('.') {
        Some((maj, min)) => (maj, Some(min)),
        None => (rest, None),
    };
    if major.len() != 4 || !major.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if let Some(sub) = minor {
        if sub.len() != 3 || !sub.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return Some(format!("T{major}.{sub}"));
    }
    Some(format!("T{major}"))
}

fn is_valid_hex_hash(raw: &str) -> bool {
    matches!(raw.len(), 32 | 40 | 64 | 128) && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Extracts and deduplicates typed `EntityRef` vertices from normalized event fields.
pub fn extract_entities(
    host_id: Option<&str>,
    network_tuple: Option<&NetworkTuple>,
    process_ctx: Option<&ProcessContext>,
    extra: &EntityExtractionInput,
) -> Vec<EntityRef> {
    let mut entities = Vec::new();
    let mut seen: HashSet<(EntityKind, String)> = HashSet::new();

    let mut push_entity =
        |kind: EntityKind, id: String, label: String, attrs: BTreeMap<String, String>| {
            let trimmed = id.trim();
            if trimmed.is_empty() {
                return;
            }
            let key = (kind, trimmed.to_owned());
            if seen.insert(key) {
                entities.push(EntityRef {
                    kind,
                    id: trimmed.to_owned(),
                    label: if label.trim().is_empty() {
                        trimmed.to_owned()
                    } else {
                        label
                    },
                    attributes: attrs,
                });
            }
        };

    if let Some(host) = host_id {
        let trimmed = host.trim();
        if !trimmed.is_empty() {
            push_entity(
                EntityKind::Host,
                trimmed.to_owned(),
                trimmed.to_owned(),
                BTreeMap::new(),
            );
        }
    }

    if let Some(tuple) = network_tuple {
        if !tuple.src_ip.is_unspecified() {
            let ip = tuple.src_ip.to_string();
            push_entity(EntityKind::Ip, ip.clone(), ip, BTreeMap::new());
        }
        if !tuple.dst_ip.is_unspecified() {
            let ip = tuple.dst_ip.to_string();
            push_entity(EntityKind::Ip, ip.clone(), ip, BTreeMap::new());
        }
    }

    for domain in &extra.domains {
        let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if !norm.is_empty() {
            push_entity(EntityKind::Domain, norm.clone(), norm, BTreeMap::new());
        }
    }

    for user in &extra.users {
        let trimmed = user.trim();
        if !trimmed.is_empty() {
            push_entity(
                EntityKind::User,
                trimmed.to_owned(),
                trimmed.to_owned(),
                BTreeMap::new(),
            );
        }
    }

    if let Some(proc_ctx) = process_ctx {
        let exe = proc_ctx.exe.trim();
        if !exe.is_empty() {
            let id = format!("{}:{}", proc_ctx.pid, exe);
            let mut attrs = BTreeMap::new();
            attrs.insert("pid".to_owned(), proc_ctx.pid.to_string());
            if let Some(ppid) = proc_ctx.ppid {
                attrs.insert("ppid".to_owned(), ppid.to_string());
            }
            push_entity(EntityKind::Process, id, exe.to_owned(), attrs);
        }
        if let Some(sha) = &proc_ctx.sha256 {
            let norm = sha.trim().to_ascii_lowercase();
            if is_valid_hex_hash(&norm) {
                push_entity(EntityKind::FileHash, norm.clone(), norm, BTreeMap::new());
            }
        }
    }

    for hash in &extra.file_hashes {
        let norm = hash.trim().to_ascii_lowercase();
        if is_valid_hex_hash(&norm) {
            push_entity(EntityKind::FileHash, norm.clone(), norm, BTreeMap::new());
        }
    }

    for rule in &extra.rule_ids {
        let trimmed = rule.trim();
        if !trimmed.is_empty() {
            push_entity(
                EntityKind::Rule,
                trimmed.to_owned(),
                trimmed.to_owned(),
                BTreeMap::new(),
            );
        }
    }

    for ent in &extra.extra_entities {
        let norm_id = match ent.kind {
            EntityKind::Domain => ent.id.trim().trim_end_matches('.').to_ascii_lowercase(),
            EntityKind::FileHash => {
                let norm = ent.id.trim().to_ascii_lowercase();
                if !is_valid_hex_hash(&norm) {
                    continue;
                }
                norm
            }
            _ => ent.id.trim().to_owned(),
        };
        push_entity(ent.kind, norm_id, ent.label.clone(), ent.attributes.clone());
    }

    entities
}

/// Normalizes, enriches entities/MITRE tags, flags `>5s` clock skew, and seals `EventEnvelope` v1.
pub fn normalize_event(input: NormalizationInput) -> Result<EventEnvelope, IngestError> {
    let entities = extract_entities(
        input.host_id.as_deref(),
        input.network_tuple.as_ref(),
        input.process_ctx.as_ref(),
        &input.extraction,
    );
    let mitre_tactics = normalize_mitre_tactics(&input.mitre_tactics);

    let envelope = EventEnvelope::new(EventEnvelopeInput {
        ingest_ts: input.ingest_ts,
        source_ts: input.source_ts,
        source_kind: input.source_kind,
        source_instance: input.source_instance,
        host_id: input.host_id,
        tenant_scope: input.tenant_scope,
        severity: input.severity,
        confidence: input.confidence,
        entities,
        network_tuple: input.network_tuple,
        process_ctx: input.process_ctx,
        mitre_tactics,
        raw_ref: input.raw_ref,
        trace_id: input.trace_id,
        span_id: input.span_id,
        redaction_state: input.redaction_state,
    })?;

    Ok(envelope)
}

/// Normalizes inbound payloads, optionally persists raw blobs in `ArtifactVault`, and publishes to `EventBus`.
pub struct IngestDispatcher {
    bus: Arc<dyn EventBus>,
    vault: Option<Arc<dyn ArtifactVault>>,
}

impl IngestDispatcher {
    /// Creates a dispatcher targeting `bus` and optional `ArtifactVault`.
    pub fn new(bus: Arc<dyn EventBus>, vault: Option<Arc<dyn ArtifactVault>>) -> Self {
        Self { bus, vault }
    }

    /// Creates a dispatcher wired directly to [`ikshaka_bus::PriorityEventBus`] and
    /// optional [`ikshaka_storage::FsArtifactVault`].
    pub fn from_priority_bus(
        bus: Arc<ikshaka_bus::PriorityEventBus>,
        vault: Option<Arc<ikshaka_storage::FsArtifactVault>>,
    ) -> Self {
        Self {
            bus,
            vault: vault.map(|v| v as Arc<dyn ArtifactVault>),
        }
    }

    /// Vaults `raw_bytes` (when configured), builds canonical `EventEnvelope` v1, and publishes to `EventBus`.
    pub async fn dispatch(
        &self,
        mut input: NormalizationInput,
        raw_bytes: Option<&[u8]>,
    ) -> Result<EventEnvelope, IngestError> {
        let priority = severity_to_bus_priority(input.severity);
        if let (Some(bytes), Some(vault)) = (raw_bytes, &self.vault)
            && input.raw_ref.is_none()
        {
            let artifact_id = vault.store(bytes, priority).await?;
            input.raw_ref = Some(artifact_id);
        }

        let envelope = normalize_event(input)?;
        let msg = BusMessage::new(priority, BusPayload::Event(Box::new(envelope.clone())));
        self.bus.publish(msg).await?;
        Ok(envelope)
    }
}
