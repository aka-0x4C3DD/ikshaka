use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use axum::Router;
use axum::http::StatusCode;
use axum::routing::post;
use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use ikshaka_core::{
    BoxFuture, CoreError, EntityKind, EntityRef, EventEnvelope, NetworkTuple, ProcessContext,
    RedactionState, Severity, SourceKind, TelemetrySource,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use tokio::sync::Mutex;

use crate::error::IngestError;
use crate::normalize::{
    EntityExtractionInput, NormalizationInput, normalize_event, parse_severity,
};

type HmacSha256 = Hmac<Sha256>;

/// Timestamp decoding format declared in `connectors/*.toml`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimestampFormat {
    #[default]
    Rfc3339,
    UnixSecs,
    UnixMillis,
    UnixNanos,
}

/// Process context JSON path mappings inside a declarative connector profile.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessMappings {
    pub pid_path: Option<String>,
    pub ppid_path: Option<String>,
    pub exe_path: Option<String>,
    pub cmdline_path: Option<String>,
    pub uid_path: Option<String>,
    pub sha256_path: Option<String>,
}

/// Network tuple JSON path mappings inside a declarative connector profile.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkMappings {
    pub src_ip_path: Option<String>,
    pub src_port_path: Option<String>,
    pub dst_ip_path: Option<String>,
    pub dst_port_path: Option<String>,
    pub proto_path: Option<String>,
    pub flow_id_path: Option<String>,
}

/// Single JSON field-to-`EntityKind` mapping rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityMappingRule {
    pub path: String,
    pub kind: EntityKind,
}

/// Zero-recompile declarative TOML profile (`connectors/*.toml`) for external security collectors.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConnectorProfile {
    pub name: String,
    pub source_kind: SourceKind,
    pub source_instance_default: String,
    pub tenant_scope_default: String,
    pub timestamp_path: String,
    #[serde(default)]
    pub timestamp_format: TimestampFormat,
    pub host_id_path: Option<String>,
    pub severity_path: Option<String>,
    pub confidence_default: f64,
    pub rule_id_path: Option<String>,
    #[serde(default)]
    pub mitre_paths: Vec<String>,
    #[serde(default)]
    pub severity_map: BTreeMap<String, Severity>,
    #[serde(default)]
    pub process_mappings: Option<ProcessMappings>,
    #[serde(default)]
    pub network_mappings: Option<NetworkMappings>,
    #[serde(default)]
    pub entity_mappings: Vec<EntityMappingRule>,
}

impl ConnectorProfile {
    /// Parses and validates a declarative TOML profile string.
    pub fn from_toml_str(toml_str: &str) -> Result<Self, IngestError> {
        let profile: Self = toml::from_str(toml_str)
            .map_err(|e| IngestError::Connector(format!("invalid connector TOML: {e}")))?;
        profile.validate()?;
        Ok(profile)
    }

    /// Loads and validates a declarative TOML profile from `path`.
    pub fn from_toml_file(path: impl AsRef<Path>) -> Result<Self, IngestError> {
        let raw = std::fs::read_to_string(path)?;
        Self::from_toml_str(&raw)
    }

    /// Validates required profile fields and confidence range.
    pub fn validate(&self) -> Result<(), IngestError> {
        if self.name.trim().is_empty() {
            return Err(IngestError::Validation {
                field: "name".to_owned(),
                reason: "connector profile name must not be empty".to_owned(),
            });
        }
        if self.source_instance_default.trim().is_empty() {
            return Err(IngestError::Validation {
                field: "source_instance_default".to_owned(),
                reason: "must not be empty".to_owned(),
            });
        }
        if self.tenant_scope_default.trim().is_empty() {
            return Err(IngestError::Validation {
                field: "tenant_scope_default".to_owned(),
                reason: "must not be empty".to_owned(),
            });
        }
        if self.timestamp_path.trim().is_empty() {
            return Err(IngestError::Validation {
                field: "timestamp_path".to_owned(),
                reason: "must not be empty".to_owned(),
            });
        }
        if !self.confidence_default.is_finite() || !(0.0..=1.0).contains(&self.confidence_default) {
            return Err(IngestError::Validation {
                field: "confidence_default".to_owned(),
                reason: "must be in 0.0..=1.0".to_owned(),
            });
        }
        Ok(())
    }
}

/// Applies a [`ConnectorProfile`] to normalize JSONL / OCSF / webhook payloads into `EventEnvelope` v1.
#[derive(Debug, Clone)]
pub struct DeclarativeMapper {
    profile: ConnectorProfile,
}

impl DeclarativeMapper {
    /// Creates a mapper bound to `profile`.
    pub fn new(profile: ConnectorProfile) -> Self {
        Self { profile }
    }

    /// Returns the underlying connector profile.
    pub fn profile(&self) -> &ConnectorProfile {
        &self.profile
    }

    /// Parses one JSON object line and normalizes it into a sealed `EventEnvelope` v1.
    pub fn normalize_json_line(
        &self,
        line: &str,
        ingest_ts: DateTime<Utc>,
    ) -> Result<EventEnvelope, IngestError> {
        let value: Value = serde_json::from_str(line)
            .map_err(|e| IngestError::Connector(format!("invalid JSON line: {e}")))?;
        self.normalize_value(&value, ingest_ts)
    }

    /// Normalizes a parsed JSON value into a sealed `EventEnvelope` v1.
    pub fn normalize_value(
        &self,
        value: &Value,
        ingest_ts: DateTime<Utc>,
    ) -> Result<EventEnvelope, IngestError> {
        let source_ts = extract_timestamp(
            value,
            &self.profile.timestamp_path,
            self.profile.timestamp_format,
        )?;
        let host_id = self
            .profile
            .host_id_path
            .as_deref()
            .and_then(|p| extract_string(value, p));

        let severity = self.resolve_severity(value);
        let network_tuple = self
            .profile
            .network_mappings
            .as_ref()
            .and_then(|m| extract_network_tuple(value, m));
        let process_ctx = self
            .profile
            .process_mappings
            .as_ref()
            .and_then(|m| extract_process_ctx(value, m));

        let mut mitre_raw = Vec::new();
        for path in &self.profile.mitre_paths {
            if let Some(v) = lookup_json_path(value, path) {
                collect_strings_from_value(v, &mut mitre_raw);
            }
        }

        let mut extra_entities = Vec::new();
        for rule in &self.profile.entity_mappings {
            if let Some(raw_val) = extract_string(value, &rule.path) {
                extra_entities.push(EntityRef {
                    kind: rule.kind,
                    id: raw_val.clone(),
                    label: raw_val,
                    attributes: BTreeMap::new(),
                });
            }
        }

        let mut rule_ids = Vec::new();
        if let Some(rule_path) = &self.profile.rule_id_path
            && let Some(rule_id) = extract_string(value, rule_path)
        {
            rule_ids.push(rule_id);
        }

        normalize_event(NormalizationInput {
            ingest_ts,
            source_ts,
            source_kind: self.profile.source_kind.clone(),
            source_instance: self.profile.source_instance_default.clone(),
            host_id,
            tenant_scope: self.profile.tenant_scope_default.clone(),
            severity,
            confidence: self.profile.confidence_default,
            network_tuple,
            process_ctx,
            mitre_tactics: mitre_raw,
            extraction: EntityExtractionInput {
                rule_ids,
                extra_entities,
                ..EntityExtractionInput::default()
            },
            raw_ref: None,
            trace_id: None,
            span_id: None,
            redaction_state: RedactionState::RawLocal,
        })
    }

    fn resolve_severity(&self, value: &Value) -> Severity {
        let Some(path) = self.profile.severity_path.as_deref() else {
            return Severity::Info;
        };
        let Some(raw) = extract_string(value, path) else {
            return Severity::Info;
        };
        let key = raw.trim().to_ascii_lowercase();
        if let Some(&mapped) = self.profile.severity_map.get(&key) {
            return mapped;
        }
        parse_severity(&key).unwrap_or(Severity::Info)
    }
}

/// Verifies an HMAC-SHA256 webhook signature (supports optional `sha256=` prefix).
pub fn verify_hmac_sha256_signature(
    secret: &[u8],
    body: &[u8],
    signature_header: &str,
) -> Result<(), IngestError> {
    let hex_str = signature_header
        .trim()
        .strip_prefix("sha256=")
        .unwrap_or_else(|| signature_header.trim());
    let provided = decode_hex(hex_str)?;
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| IngestError::Connector(format!("invalid HMAC key: {e}")))?;
    mac.update(body);
    mac.verify_slice(&provided)
        .map_err(|_| IngestError::Connector("webhook HMAC-SHA256 verification failed".to_owned()))
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, IngestError> {
    if hex.is_empty() || !hex.len().is_multiple_of(2) {
        return Err(IngestError::Connector(
            "invalid hex signature length".to_owned(),
        ));
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    let (pairs, _) = hex.as_bytes().as_chunks::<2>();
    for pair in pairs {
        let pair_str = std::str::from_utf8(pair)
            .map_err(|_| IngestError::Connector("non-UTF8 hex signature".to_owned()))?;
        let byte = u8::from_str_radix(pair_str, 16)
            .map_err(|_| IngestError::Connector("invalid hex byte in signature".to_owned()))?;
        bytes.push(byte);
    }
    Ok(bytes)
}

fn lookup_json_path<'a>(mut current: &'a Value, path: &str) -> Option<&'a Value> {
    let mut remaining = path.trim();
    while !remaining.is_empty() {
        let Value::Object(map) = current else {
            return None;
        };
        if let Some(exact) = map.get(remaining) {
            return Some(exact);
        }
        let (head, tail) = remaining.split_once('.')?;
        current = map.get(head)?;
        remaining = tail;
    }
    Some(current)
}

fn extract_string(root: &Value, path: &str) -> Option<String> {
    match lookup_json_path(root, path)? {
        Value::String(s) => {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_owned())
        }
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn extract_u32(root: &Value, path: &str) -> Option<u32> {
    match lookup_json_path(root, path)? {
        Value::Number(n) => n.as_u64().and_then(|v| u32::try_from(v).ok()),
        Value::String(s) => s.trim().parse::<u32>().ok(),
        _ => None,
    }
}

fn extract_u16(root: &Value, path: &str) -> Option<u16> {
    match lookup_json_path(root, path)? {
        Value::Number(n) => n.as_u64().and_then(|v| u16::try_from(v).ok()),
        Value::String(s) => s.trim().parse::<u16>().ok(),
        _ => None,
    }
}

fn collect_strings_from_value(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::String(s) => {
            for part in s.split(',') {
                let t = part.trim();
                if !t.is_empty() {
                    out.push(t.to_owned());
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_strings_from_value(item, out);
            }
        }
        _ => {}
    }
}

fn extract_timestamp(
    root: &Value,
    path: &str,
    format: TimestampFormat,
) -> Result<DateTime<Utc>, IngestError> {
    let raw = lookup_json_path(root, path)
        .ok_or_else(|| IngestError::Connector(format!("missing timestamp field `{path}`")))?;

    match format {
        TimestampFormat::Rfc3339 => {
            let s = raw.as_str().ok_or_else(|| {
                IngestError::Connector(format!("timestamp field `{path}` must be RFC 3339 string"))
            })?;
            DateTime::parse_from_rfc3339(s)
                .or_else(|_| DateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f%z"))
                .or_else(|_| DateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%z"))
                .map(|dt| dt.with_timezone(&Utc))
                .map_err(|e| IngestError::Connector(format!("invalid RFC 3339 timestamp: {e}")))
        }
        TimestampFormat::UnixSecs => {
            let secs = raw_as_i64(raw, path)?;
            DateTime::from_timestamp(secs, 0)
                .ok_or_else(|| IngestError::Connector(format!("out-of-range unix_secs `{secs}`")))
        }
        TimestampFormat::UnixMillis => {
            let ms = raw_as_i64(raw, path)?;
            DateTime::from_timestamp_millis(ms)
                .ok_or_else(|| IngestError::Connector(format!("out-of-range unix_millis `{ms}`")))
        }
        TimestampFormat::UnixNanos => {
            let ns = raw_as_i64(raw, path)?;
            Ok(DateTime::from_timestamp_nanos(ns))
        }
    }
}

fn raw_as_i64(raw: &Value, path: &str) -> Result<i64, IngestError> {
    match raw {
        Value::Number(n) => n
            .as_i64()
            .ok_or_else(|| IngestError::Connector(format!("non-integer timestamp `{path}`"))),
        Value::String(s) => s.trim().parse::<i64>().map_err(|e| {
            IngestError::Connector(format!("invalid integer timestamp `{path}`: {e}"))
        }),
        _ => Err(IngestError::Connector(format!(
            "unsupported timestamp value type on `{path}`"
        ))),
    }
}

fn extract_process_ctx(root: &Value, map: &ProcessMappings) -> Option<ProcessContext> {
    let pid = map.pid_path.as_deref().and_then(|p| extract_u32(root, p))?;
    let exe = map
        .exe_path
        .as_deref()
        .and_then(|p| extract_string(root, p))?;
    Some(ProcessContext {
        pid,
        ppid: map.ppid_path.as_deref().and_then(|p| extract_u32(root, p)),
        exe,
        cmdline: map
            .cmdline_path
            .as_deref()
            .and_then(|p| extract_string(root, p)),
        uid: map.uid_path.as_deref().and_then(|p| extract_u32(root, p)),
        sha256: map
            .sha256_path
            .as_deref()
            .and_then(|p| extract_string(root, p)),
    })
}

fn extract_network_tuple(root: &Value, map: &NetworkMappings) -> Option<NetworkTuple> {
    let src_ip: IpAddr = map
        .src_ip_path
        .as_deref()
        .and_then(|p| extract_string(root, p))
        .and_then(|s| s.parse().ok())?;
    let dst_ip: IpAddr = map
        .dst_ip_path
        .as_deref()
        .and_then(|p| extract_string(root, p))
        .and_then(|s| s.parse().ok())?;

    Some(NetworkTuple {
        src_ip,
        src_port: map
            .src_port_path
            .as_deref()
            .and_then(|p| extract_u16(root, p))
            .unwrap_or(0),
        dst_ip,
        dst_port: map
            .dst_port_path
            .as_deref()
            .and_then(|p| extract_u16(root, p))
            .unwrap_or(0),
        proto: map
            .proto_path
            .as_deref()
            .and_then(|p| extract_string(root, p))
            .unwrap_or_else(|| "unknown".to_owned()),
        flow_id: map
            .flow_id_path
            .as_deref()
            .and_then(|p| extract_string(root, p)),
    })
}

/// Transport kind for universal declarative collectors (`JSONL`, `TLS Syslog`, `Webhook`, `UDS`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeclarativeTransport {
    JsonlFile(PathBuf),
    TlsSyslog(String),
    HttpWebhook {
        bind_addr: String,
        hmac_secret: Option<Vec<u8>>,
    },
    UnixSocket(PathBuf),
}

/// Configuration for [`DeclarativeSource`].
#[derive(Debug, Clone)]
pub struct DeclarativeCollectorConfig {
    pub profile: ConnectorProfile,
    pub transport: DeclarativeTransport,
    pub max_line_bytes: usize,
}

impl Default for DeclarativeCollectorConfig {
    fn default() -> Self {
        Self {
            profile: ConnectorProfile {
                name: "default-jsonl".to_owned(),
                source_kind: SourceKind::Jsonl,
                source_instance_default: "declarative-jsonl-01".to_owned(),
                tenant_scope_default: "default".to_owned(),
                timestamp_path: "timestamp".to_owned(),
                timestamp_format: TimestampFormat::Rfc3339,
                host_id_path: None,
                severity_path: None,
                confidence_default: 0.8,
                rule_id_path: None,
                mitre_paths: Vec::new(),
                severity_map: BTreeMap::new(),
                process_mappings: None,
                network_mappings: None,
                entity_mappings: Vec::new(),
            },
            transport: DeclarativeTransport::JsonlFile(PathBuf::from(
                "/var/log/ikshaka/events.jsonl",
            )),
            max_line_bytes: 256 * 1024,
        }
    }
}

/// Universal zero-recompile `TelemetrySource` adapter driven by `connectors/*.toml`.
pub struct DeclarativeSource {
    config: DeclarativeCollectorConfig,
    buffer: Mutex<VecDeque<EventEnvelope>>,
    healthy: AtomicBool,
}

impl DeclarativeSource {
    /// Creates a new disconnected `DeclarativeSource`.
    pub fn new(config: DeclarativeCollectorConfig) -> Self {
        Self {
            config,
            buffer: Mutex::new(VecDeque::new()),
            healthy: AtomicBool::new(false),
        }
    }

    /// Returns the collector configuration.
    pub fn config(&self) -> &DeclarativeCollectorConfig {
        &self.config
    }

    /// Builds an authenticated webhook router shell for Wave 2 HTTP ingestion.
    pub fn webhook_router(&self) -> Router {
        Router::new().route(
            "/v1/ingest",
            post(|| async { StatusCode::SERVICE_UNAVAILABLE }),
        )
    }
}

impl TelemetrySource for DeclarativeSource {
    fn source_kind(&self) -> SourceKind {
        self.config.profile.source_kind.clone()
    }

    fn source_instance(&self) -> &str {
        &self.config.profile.source_instance_default
    }

    fn poll_batch(
        &self,
        max_events: usize,
    ) -> BoxFuture<'_, Result<Vec<EventEnvelope>, CoreError>> {
        Box::pin(async move {
            if !self.healthy.load(Ordering::Acquire) {
                return Err(CoreError::BackendUnavailable(
                    "declarative collector loop is not running".to_owned(),
                ));
            }
            let mut guard = self.buffer.lock().await;
            let count = max_events.min(guard.len());
            Ok(guard.drain(..count).collect())
        })
    }

    fn health_status(&self) -> BoxFuture<'_, Result<bool, CoreError>> {
        Box::pin(async move { Ok(self.healthy.load(Ordering::Acquire)) })
    }
}
