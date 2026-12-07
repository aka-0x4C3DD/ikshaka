use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::serve::Listener as AxumListener;
use chrono::{DateTime, Datelike, NaiveDateTime, TimeDelta, Utc};
use hmac::{Hmac, KeyInit, Mac};
use ikshaka_core::{
    ArtifactVault, BoxFuture, BusMessage, BusPayload, CoreError, EntityKind, EntityRef, EventBus,
    EventEnvelope, NetworkTuple, ProcessContext, RedactionState, Severity, SourceKind,
    TelemetrySource,
};
use ikshaka_policy::{HybridEgressGate, SecretScrubber, SessionPseudonymizer, is_strict_file_hash};
use ikshaka_storage::CursorDedupStore;
use notify::{EventKind as NotifyEventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::error::IngestError;
use crate::normalize::{
    EntityExtractionInput, NormalizationInput, normalize_event, parse_severity,
    severity_to_bus_priority,
};
use crate::rate_limit::{
    RateDecision, SourceRateLimiter, check_frame_bytes, check_line_bytes,
    emit_telemetry_shed_if_needed,
};
use crate::tls::{build_mtls_server_config, build_tls_acceptor};

type HmacSha256 = Hmac<Sha256>;

const DEFAULT_MAX_BUFFERED_EVENTS: usize = 10_000;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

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
    #[serde(default)]
    pub trace_id_path: Option<String>,
    #[serde(default)]
    pub span_id_path: Option<String>,
}

impl ConnectorProfile {
    /// Parses and validates a declarative TOML profile string.
    pub fn from_toml_str(toml_str: &str) -> Result<Self, IngestError> {
        let mut profile: Self = toml::from_str(toml_str)
            .map_err(|e| IngestError::Connector(format!("invalid connector TOML: {e}")))?;
        profile.severity_map = profile
            .severity_map
            .into_iter()
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v))
            .collect();
        profile.validate()?;
        Ok(profile)
    }

    /// Loads and validates a declarative TOML profile from `path`.
    pub fn from_toml_file(path: impl AsRef<Path>) -> Result<Self, IngestError> {
        let raw = fs::read_to_string(path)?;
        Self::from_toml_str(&raw)
    }

    /// Validates required profile fields and confidence range.
    pub fn validate(&self) -> Result<(), IngestError> {
        require_non_blank_field("name", &self.name)?;
        require_non_blank_field("source_instance_default", &self.source_instance_default)?;
        require_non_blank_field("tenant_scope_default", &self.tenant_scope_default)?;
        require_non_blank_field("timestamp_path", &self.timestamp_path)?;
        if !self.confidence_default.is_finite() || !(0.0..=1.0).contains(&self.confidence_default) {
            return Err(IngestError::Validation {
                field: "confidence_default".to_owned(),
                reason: "must be in 0.0..=1.0".to_owned(),
            });
        }
        Ok(())
    }
}

/// Loads and validates all `*.toml` connector profiles from `dir` without recompilation.
pub fn load_connector_profiles(
    dir: impl AsRef<Path>,
) -> Result<Vec<ConnectorProfile>, IngestError> {
    let dir = dir.as_ref();
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) == Some("toml") {
            paths.push(path);
        }
    }
    paths.sort();
    let mut profiles = Vec::with_capacity(paths.len());
    for path in paths {
        profiles.push(ConnectorProfile::from_toml_file(path)?);
    }
    Ok(profiles)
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

        let trace_id = self
            .profile
            .trace_id_path
            .as_deref()
            .and_then(|p| extract_string(value, p));
        let span_id = self
            .profile
            .span_id_path
            .as_deref()
            .and_then(|p| extract_string(value, p));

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
            trace_id,
            span_id,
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

fn require_non_blank_field(field: &str, value: &str) -> Result<(), IngestError> {
    if value.trim().is_empty() {
        return Err(IngestError::Validation {
            field: field.to_owned(),
            reason: "must not be empty".to_owned(),
        });
    }
    Ok(())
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
        Value::String(s) => parse_u32_flex(s),
        _ => None,
    }
}

fn parse_u32_flex(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u32>().ok()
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
                let mut t = part.trim();
                if let Some(rest) = t.strip_prefix("technique_id=") {
                    t = rest.trim();
                }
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
    parse_timestamp_value(raw, path, format)
}

fn parse_timestamp_value(
    raw: &Value,
    path: &str,
    format: TimestampFormat,
) -> Result<DateTime<Utc>, IngestError> {
    match format {
        TimestampFormat::Rfc3339 => {
            let s = raw.as_str().ok_or_else(|| {
                IngestError::Connector(format!("timestamp field `{path}` must be RFC 3339 string"))
            })?;
            parse_rfc3339_flex(s)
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

fn parse_rfc3339_flex(s: &str) -> Result<DateTime<Utc>, IngestError> {
    DateTime::parse_from_rfc3339(s.trim())
        .or_else(|_| DateTime::parse_from_str(s.trim(), "%Y-%m-%dT%H:%M:%S%.f%z"))
        .or_else(|_| DateTime::parse_from_str(s.trim(), "%Y-%m-%dT%H:%M:%S%z"))
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| IngestError::Connector(format!("invalid RFC 3339 timestamp: {e}")))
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
                trace_id_path: None,
                span_id_path: None,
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

/// Snapshot of admission, rejection, and throttling counters for Wave 2 collectors.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CollectorStats {
    pub accepted: u64,
    pub rejected_oversized: u64,
    pub rejected_parse: u64,
    pub rejected_tls: u64,
    pub rejected_auth: u64,
    pub rejected_uid: u64,
    pub throttled: u64,
}

struct CollectorPipeline {
    source_instance: String,
    buffer: Mutex<VecDeque<EventEnvelope>>,
    max_buffered_events: usize,
    healthy: AtomicBool,
    rate_limiter: Option<Arc<SourceRateLimiter>>,
    vault: Option<Arc<dyn ArtifactVault>>,
    bus: Option<Arc<dyn EventBus>>,
    hybrid_gate: Option<Arc<HybridEgressGate>>,
    scrubber: SecretScrubber,
    pseudonymizer: Mutex<Option<SessionPseudonymizer>>,
    accepted: AtomicU64,
    rejected_oversized: AtomicU64,
    rejected_parse: AtomicU64,
    rejected_tls: AtomicU64,
    rejected_auth: AtomicU64,
    rejected_uid: AtomicU64,
    throttled: AtomicU64,
}

impl CollectorPipeline {
    fn new(source_instance: String) -> Self {
        Self {
            source_instance,
            buffer: Mutex::new(VecDeque::new()),
            max_buffered_events: DEFAULT_MAX_BUFFERED_EVENTS,
            healthy: AtomicBool::new(false),
            rate_limiter: None,
            vault: None,
            bus: None,
            hybrid_gate: None,
            scrubber: SecretScrubber::default(),
            pseudonymizer: Mutex::new(None),
            accepted: AtomicU64::new(0),
            rejected_oversized: AtomicU64::new(0),
            rejected_parse: AtomicU64::new(0),
            rejected_tls: AtomicU64::new(0),
            rejected_auth: AtomicU64::new(0),
            rejected_uid: AtomicU64::new(0),
            throttled: AtomicU64::new(0),
        }
    }

    fn stats(&self) -> CollectorStats {
        CollectorStats {
            accepted: self.accepted.load(Ordering::Acquire),
            rejected_oversized: self.rejected_oversized.load(Ordering::Acquire),
            rejected_parse: self.rejected_parse.load(Ordering::Acquire),
            rejected_tls: self.rejected_tls.load(Ordering::Acquire),
            rejected_auth: self.rejected_auth.load(Ordering::Acquire),
            rejected_uid: self.rejected_uid.load(Ordering::Acquire),
            throttled: self.throttled.load(Ordering::Acquire),
        }
    }

    fn set_healthy(&self, val: bool) {
        self.healthy.store(val, Ordering::Release);
    }

    fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
    }

    fn inc_oversized(&self) {
        self.rejected_oversized.fetch_add(1, Ordering::AcqRel);
    }

    fn inc_parse_err(&self) {
        self.rejected_parse.fetch_add(1, Ordering::AcqRel);
    }

    fn inc_tls_err(&self) {
        self.rejected_tls.fetch_add(1, Ordering::AcqRel);
    }

    fn inc_auth_err(&self) {
        self.rejected_auth.fetch_add(1, Ordering::AcqRel);
    }

    #[cfg(unix)]
    fn inc_uid_err(&self) {
        self.rejected_uid.fetch_add(1, Ordering::AcqRel);
    }

    async fn poll_batch(
        &self,
        max_events: usize,
        unhealthy_msg: &str,
    ) -> Result<Vec<EventEnvelope>, CoreError> {
        if !self.is_healthy() {
            return Err(CoreError::BackendUnavailable(unhealthy_msg.to_owned()));
        }
        let mut guard = self.buffer.lock().await;
        let count = max_events.min(guard.len());
        Ok(guard.drain(..count).collect())
    }

    async fn with_pseudonymizer<F, R>(&self, f: F) -> Result<R, CoreError>
    where
        F: FnOnce(&mut SessionPseudonymizer) -> R,
    {
        let mut guard = self.pseudonymizer.lock().await;
        if guard.is_none() {
            *guard = Some(SessionPseudonymizer::new()?);
        }
        let pseudo = guard
            .as_mut()
            .ok_or_else(|| CoreError::Internal("missing pseudonymizer".to_owned()))?;
        Ok(f(pseudo))
    }

    async fn ingest_envelope(
        &self,
        mut env: EventEnvelope,
        raw_bytes: &[u8],
    ) -> Result<bool, IngestError> {
        let priority = severity_to_bus_priority(env.severity);
        if let Some(limiter) = &self.rate_limiter
            && matches!(
                limiter.admit_with_priority(&self.source_instance, priority, 1),
                RateDecision::Throttled { .. }
            )
        {
            self.throttled.fetch_add(1, Ordering::AcqRel);
            if let Some(bus) = &self.bus {
                let _ = emit_telemetry_shed_if_needed(
                    bus.as_ref(),
                    1,
                    format!("rate limit shed for `{}`", self.source_instance),
                )
                .await;
            }
            return Ok(false);
        }

        // Scrub secrets/credentials cleanly before buffering/dispatching.
        let mut modified = self
            .with_pseudonymizer(|pseudo| scrub_raw_local_secrets(&self.scrubber, pseudo, &mut env))
            .await?;

        if let Some(vault) = &self.vault
            && env.raw_ref.is_none()
        {
            let artifact_id = vault.store(raw_bytes, priority).await?;
            env.raw_ref = Some(artifact_id);
            modified = true;
        }

        if modified {
            env.recompute_integrity()?;
        }

        if let Some(gate) = &self.hybrid_gate {
            let (scrubbed, _) = self
                .with_pseudonymizer(|pseudo| gate.prepare_envelope_for_hybrid(&env, pseudo))
                .await??;
            gate.validate_hybrid_envelope_egress(&scrubbed)?;
            env = scrubbed;
        }

        if let Some(bus) = &self.bus {
            let msg = BusMessage::new(priority, BusPayload::Event(Box::new(env.clone())));
            bus.publish(msg).await?;
        }

        {
            let mut buf = self.buffer.lock().await;
            if buf.len() >= self.max_buffered_events {
                buf.pop_front();
            }
            buf.push_back(env);
        }
        self.accepted.fetch_add(1, Ordering::AcqRel);
        Ok(true)
    }
}

fn scrub_raw_local_secrets(
    scrubber: &SecretScrubber,
    pseudo: &mut SessionPseudonymizer,
    env: &mut EventEnvelope,
) -> bool {
    let mut changed = false;

    let (inst, c_inst) = scrubber.scrub_with_pseudonymizer(&env.source_instance, pseudo);
    if inst != env.source_instance {
        env.source_instance = inst;
        changed = true;
    }
    let _ = c_inst;

    let (tenant, _) = scrubber.scrub_with_pseudonymizer(&env.tenant_scope, pseudo);
    if tenant != env.tenant_scope {
        env.tenant_scope = tenant;
        changed = true;
    }

    if let Some(tid) = env.trace_id.take() {
        let (clean, _) = scrubber.scrub_with_pseudonymizer(&tid, pseudo);
        if clean != tid {
            changed = true;
        }
        env.trace_id = Some(clean);
    }
    if let Some(sid) = env.span_id.take() {
        let (clean, _) = scrubber.scrub_with_pseudonymizer(&sid, pseudo);
        if clean != sid {
            changed = true;
        }
        env.span_id = Some(clean);
    }

    for tactic in &mut env.mitre_tactics {
        let (clean, _) = scrubber.scrub_with_pseudonymizer(tactic, pseudo);
        if clean != *tactic {
            *tactic = clean;
            changed = true;
        }
    }

    if let Some(pctx) = &mut env.process_ctx {
        let (exe, _) = scrubber.scrub_with_pseudonymizer(&pctx.exe, pseudo);
        if exe != pctx.exe {
            pctx.exe = exe;
            changed = true;
        }
        if let Some(cmd) = pctx.cmdline.take() {
            let (clean, _) = scrubber.scrub_with_pseudonymizer(&cmd, pseudo);
            if clean != cmd {
                changed = true;
            }
            pctx.cmdline = Some(clean);
        }
        if let Some(sha) = pctx.sha256.take() {
            let clean = if is_strict_file_hash(&sha) {
                sha
            } else {
                let (s, _) = scrubber.scrub_with_pseudonymizer(&sha, pseudo);
                if s != sha {
                    changed = true;
                }
                s
            };
            pctx.sha256 = Some(clean);
        }
    }

    for ent in &mut env.entities {
        if matches!(ent.kind, EntityKind::Rule | EntityKind::Domain) {
            let (id_s, _) = scrubber.scrub_with_pseudonymizer(&ent.id, pseudo);
            let (lbl_s, _) = scrubber.scrub_with_pseudonymizer(&ent.label, pseudo);
            if id_s != ent.id || lbl_s != ent.label {
                ent.id = id_s;
                ent.label = lbl_s;
                changed = true;
            }
        }
        for val in ent.attributes.values_mut() {
            let (v_s, _) = scrubber.scrub_with_pseudonymizer(val, pseudo);
            if v_s != *val {
                *val = v_s;
                changed = true;
            }
        }
    }

    changed
}

fn pipeline_mut(pipeline: &mut Arc<CollectorPipeline>) -> &mut CollectorPipeline {
    Arc::get_mut(pipeline).expect("unique CollectorPipeline during builder phase")
}

fn prepare_mtls_listener(
    cert_pem: &[u8],
    key_pem: &[u8],
    ca_pem: &[u8],
) -> Result<TlsAcceptor, IngestError> {
    let server_cfg = build_mtls_server_config(cert_pem, key_pem, ca_pem)?;
    Ok(build_tls_acceptor(server_cfg))
}

struct RunningTask {
    shutdown_tx: watch::Sender<bool>,
    handle: JoinHandle<()>,
}

struct TaskHandleSlot {
    inner: Mutex<Option<RunningTask>>,
}

impl TaskHandleSlot {
    fn new() -> Self {
        Self {
            inner: Mutex::new(None),
        }
    }

    async fn store(
        &self,
        shutdown_tx: watch::Sender<bool>,
        handle: JoinHandle<()>,
    ) -> Result<(), IngestError> {
        let mut guard = self.inner.lock().await;
        if guard.is_some() {
            return Err(IngestError::Connector(
                "collector is already running".to_owned(),
            ));
        }
        *guard = Some(RunningTask {
            shutdown_tx,
            handle,
        });
        Ok(())
    }

    async fn stop(&self, pipeline: &CollectorPipeline) {
        pipeline.set_healthy(false);
        let task = self.inner.lock().await.take();
        if let Some(t) = task {
            let _ = t.shutdown_tx.send(true);
            let _ = t.handle.await;
        }
    }

    fn signal_drop(&self) {
        if let Ok(guard) = self.inner.try_lock()
            && let Some(t) = guard.as_ref()
        {
            let _ = t.shutdown_tx.send(true);
        }
    }
}

/// Configuration for [`DeclarativeJsonlSource`].
#[derive(Debug, Clone)]
pub struct DeclarativeJsonlConfig {
    pub profile: ConnectorProfile,
    pub file_path: PathBuf,
    pub max_line_bytes: usize,
    pub poll_interval: Duration,
    pub cursor_key: Option<String>,
}

impl DeclarativeJsonlConfig {
    /// Validates connector profile, target file path, and byte/interval bounds.
    pub fn validate(&self) -> Result<(), IngestError> {
        self.profile.validate()?;
        if self.file_path.as_os_str().is_empty() {
            return Err(IngestError::Validation {
                field: "file_path".to_owned(),
                reason: "must not be empty".to_owned(),
            });
        }
        if self.max_line_bytes == 0 {
            return Err(IngestError::Validation {
                field: "max_line_bytes".to_owned(),
                reason: "must be positive".to_owned(),
            });
        }
        if self.poll_interval.is_zero() {
            return Err(IngestError::Validation {
                field: "poll_interval".to_owned(),
                reason: "must be positive".to_owned(),
            });
        }
        Ok(())
    }
}

/// Live `notify 9.0.0` + `CursorDedupStore` JSONL `TelemetrySource` driven by `ConnectorProfile`.
pub struct DeclarativeJsonlSource {
    config: DeclarativeJsonlConfig,
    pipeline: Arc<CollectorPipeline>,
    cursor_store: Option<Arc<CursorDedupStore>>,
    task: TaskHandleSlot,
}

impl DeclarativeJsonlSource {
    /// Creates a disconnected `DeclarativeJsonlSource`.
    pub fn new(config: DeclarativeJsonlConfig) -> Self {
        let instance = config.profile.source_instance_default.clone();
        Self {
            config,
            pipeline: Arc::new(CollectorPipeline::new(instance)),
            cursor_store: None,
            task: TaskHandleSlot::new(),
        }
    }

    /// Attaches a durable `CursorDedupStore` for monotonic byte-offset resume.
    pub fn with_cursor_store(mut self, store: Arc<CursorDedupStore>) -> Self {
        self.cursor_store = Some(store);
        self
    }

    /// Attaches an `ArtifactVault` to persist raw telemetry lines (`raw_ref`).
    pub fn with_vault(mut self, vault: Arc<dyn ArtifactVault>) -> Self {
        pipeline_mut(&mut self.pipeline).vault = Some(vault);
        self
    }

    /// Attaches an `EventBus` to publish normalized `EventEnvelope` and `TelemetryShed` signals.
    pub fn with_bus(mut self, bus: Arc<dyn EventBus>) -> Self {
        pipeline_mut(&mut self.pipeline).bus = Some(bus);
        self
    }

    /// Attaches a `SourceRateLimiter` enforcing `ING-03` priority shedding.
    pub fn with_rate_limiter(mut self, limiter: Arc<SourceRateLimiter>) -> Self {
        pipeline_mut(&mut self.pipeline).rate_limiter = Some(limiter);
        self
    }

    /// Attaches a `HybridEgressGate` for `HybridEdgeCloud` PII scrubbing (`PiiScrubbed`).
    pub fn with_hybrid_egress_gate(mut self, gate: Arc<HybridEgressGate>) -> Self {
        pipeline_mut(&mut self.pipeline).hybrid_gate = Some(gate);
        self
    }

    /// Returns the collector configuration.
    pub fn config(&self) -> &DeclarativeJsonlConfig {
        &self.config
    }

    /// Returns admission/rejection statistics.
    pub fn stats(&self) -> CollectorStats {
        self.pipeline.stats()
    }

    /// Starts the `notify 9.0.0` watcher and JSONL tailing loop.
    pub async fn start(&self) -> Result<(), IngestError> {
        self.config.validate()?;
        let parent_dir = self
            .config
            .file_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        fs::create_dir_all(&parent_dir)?;

        let cursor_key = resolve_cursor_key(&self.config);
        let saved_offset = match &self.cursor_store {
            Some(store) => store.get_cursor(&cursor_key)?.unwrap_or(0),
            None => 0,
        };

        let (notify_tx, mut notify_rx) = mpsc::channel::<()>(16);
        let mut watcher = RecommendedWatcher::new(
            move |res: notify::Result<notify::Event>| {
                if let Ok(ev) = res
                    && matches!(
                        ev.kind,
                        NotifyEventKind::Create(_)
                            | NotifyEventKind::Modify(_)
                            | NotifyEventKind::Any
                    )
                {
                    let _ = notify_tx.try_send(());
                }
            },
            notify::Config::default(),
        )
        .map_err(|e| IngestError::Connector(format!("init notify watcher: {e}")))?;
        watcher
            .watch(&parent_dir, RecursiveMode::NonRecursive)
            .map_err(|e| {
                IngestError::Connector(format!("watch directory `{}`: {e}", parent_dir.display()))
            })?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let pipeline = Arc::clone(&self.pipeline);
        let cursor_store = self.cursor_store.clone();
        let file_path = self.config.file_path.clone();
        let mapper = DeclarativeMapper::new(self.config.profile.clone());
        let max_line_bytes = self.config.max_line_bytes;
        let poll_interval = self.config.poll_interval;

        pipeline.set_healthy(true);
        let handle = tokio::spawn(async move {
            let _watcher_guard = watcher;
            let mut state = JsonlTailState {
                file_path,
                mapper,
                max_line_bytes,
                offset: saved_offset,
                persisted_offset: saved_offset,
                cursor_key,
                cursor_store,
                pipeline: pipeline.clone(),
            };
            let _ = state.drain_available().await;

            let mut ticker = tokio::time::interval(poll_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    biased;
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = notify_rx.recv() => {
                        let _ = state.drain_available().await;
                    }
                    _ = ticker.tick() => {
                        let _ = state.drain_available().await;
                    }
                }
            }
            pipeline.set_healthy(false);
        });

        self.task.store(shutdown_tx, handle).await
    }

    /// Gracefully stops the JSONL tailing loop.
    pub async fn stop(&self) {
        self.task.stop(&self.pipeline).await;
    }
}

impl Drop for DeclarativeJsonlSource {
    fn drop(&mut self) {
        self.task.signal_drop();
    }
}

impl TelemetrySource for DeclarativeJsonlSource {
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
            self.pipeline
                .poll_batch(max_events, "declarative JSONL watcher is not running")
                .await
        })
    }

    fn health_status(&self) -> BoxFuture<'_, Result<bool, CoreError>> {
        Box::pin(async move { Ok(self.pipeline.is_healthy()) })
    }
}

fn resolve_cursor_key(cfg: &DeclarativeJsonlConfig) -> String {
    if let Some(custom) = &cfg.cursor_key {
        return custom.clone();
    }
    let parent_canon = cfg
        .file_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .and_then(|p| fs::canonicalize(p).ok())
        .unwrap_or_else(|| {
            cfg.file_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_default()
        });
    let fname = cfg
        .file_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "events.jsonl".to_owned());
    format!(
        "declarative:{}:{}",
        cfg.profile.name,
        parent_canon.join(fname).display()
    )
}

struct JsonlTailState {
    file_path: PathBuf,
    mapper: DeclarativeMapper,
    max_line_bytes: usize,
    offset: u64,
    persisted_offset: u64,
    cursor_key: String,
    cursor_store: Option<Arc<CursorDedupStore>>,
    pipeline: Arc<CollectorPipeline>,
}

impl JsonlTailState {
    async fn drain_available(&mut self) -> Result<(), IngestError> {
        let meta = match fs::symlink_metadata(&self.file_path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        if meta.file_type().is_symlink() {
            return Err(IngestError::Core(CoreError::PolicyViolation {
                rule: "no-symlink-target".to_owned(),
                reason: format!("refusing symlink JSONL file `{}`", self.file_path.display()),
            }));
        }
        let file_len = meta.len();
        if file_len < self.offset {
            self.offset = 0;
        }
        if file_len == self.offset {
            return Ok(());
        }

        let mut file = fs::File::open(&self.file_path)?;
        file.seek(SeekFrom::Start(self.offset))?;

        let mut line_buf = Vec::new();
        let mut oversized = false;
        let mut chunk = [0u8; 8192];
        let mut complete_lines: Vec<(Vec<u8>, u64, bool)> = Vec::new();
        let mut scan_offset = self.offset;

        loop {
            let n = file.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            for &b in &chunk[..n] {
                if b == b'\n' {
                    scan_offset += 1;
                    let taken = std::mem::take(&mut line_buf);
                    complete_lines.push((taken, scan_offset, oversized));
                    oversized = false;
                } else {
                    scan_offset += 1;
                    if !oversized {
                        if line_buf.len() >= self.max_line_bytes {
                            oversized = true;
                            line_buf.clear();
                        } else {
                            line_buf.push(b);
                        }
                    }
                }
            }
        }

        for (mut raw_line, next_offset, was_oversized) in complete_lines {
            if was_oversized {
                self.pipeline.inc_oversized();
                self.offset = next_offset;
                continue;
            }
            if raw_line.ends_with(b"\r") {
                raw_line.pop();
            }
            if raw_line.iter().all(|b| b.is_ascii_whitespace()) {
                self.offset = next_offset;
                continue;
            }
            let Ok(line_str) = std::str::from_utf8(&raw_line) else {
                self.pipeline.inc_parse_err();
                self.offset = next_offset;
                continue;
            };
            match self.mapper.normalize_json_line(line_str, Utc::now()) {
                Ok(env) => {
                    let _ = self.pipeline.ingest_envelope(env, &raw_line).await;
                }
                Err(_) => {
                    self.pipeline.inc_parse_err();
                }
            }
            self.offset = next_offset;
        }

        if let Some(store) = &self.cursor_store
            && self.offset > self.persisted_offset
        {
            store.advance_cursor(&self.cursor_key, self.offset)?;
            self.persisted_offset = self.offset;
        }
        Ok(())
    }
}

/// Configuration for [`TlsSyslogReceiver`].
#[derive(Debug, Clone)]
pub struct TlsSyslogConfig {
    pub bind_addr: SocketAddr,
    pub source_instance: String,
    pub tenant_scope: String,
    pub server_cert_pem: Vec<u8>,
    pub server_key_pem: Vec<u8>,
    pub client_ca_pem: Vec<u8>,
    pub max_line_bytes: usize,
}

impl TlsSyslogConfig {
    /// Validates syslog listener parameters and mandatory mTLS credentials.
    pub fn validate(&self) -> Result<(), IngestError> {
        require_non_blank_field("source_instance", &self.source_instance)?;
        require_non_blank_field("tenant_scope", &self.tenant_scope)?;
        if self.max_line_bytes == 0 {
            return Err(IngestError::Validation {
                field: "max_line_bytes".to_owned(),
                reason: "must be positive".to_owned(),
            });
        }
        validate_mtls_materials(
            &self.server_cert_pem,
            &self.server_key_pem,
            &self.client_ca_pem,
        )
    }
}

/// Mandatory-mTLS RFC 5424 & RFC 3164 Syslog TCP `TelemetrySource` receiver.
pub struct TlsSyslogReceiver {
    config: TlsSyslogConfig,
    pipeline: Arc<CollectorPipeline>,
    bound_addr: Mutex<Option<SocketAddr>>,
    task: TaskHandleSlot,
}

impl TlsSyslogReceiver {
    /// Creates a new disconnected `TlsSyslogReceiver`.
    pub fn new(config: TlsSyslogConfig) -> Self {
        let instance = config.source_instance.clone();
        Self {
            config,
            pipeline: Arc::new(CollectorPipeline::new(instance)),
            bound_addr: Mutex::new(None),
            task: TaskHandleSlot::new(),
        }
    }

    /// Attaches an `ArtifactVault` to persist raw Syslog frames (`raw_ref`).
    pub fn with_vault(mut self, vault: Arc<dyn ArtifactVault>) -> Self {
        pipeline_mut(&mut self.pipeline).vault = Some(vault);
        self
    }

    /// Attaches an `EventBus` to publish normalized Syslog events.
    pub fn with_bus(mut self, bus: Arc<dyn EventBus>) -> Self {
        pipeline_mut(&mut self.pipeline).bus = Some(bus);
        self
    }

    /// Attaches a `SourceRateLimiter` enforcing `ING-03` priority shedding.
    pub fn with_rate_limiter(mut self, limiter: Arc<SourceRateLimiter>) -> Self {
        pipeline_mut(&mut self.pipeline).rate_limiter = Some(limiter);
        self
    }

    /// Attaches a `HybridEgressGate` for `HybridEdgeCloud` PII scrubbing.
    pub fn with_hybrid_egress_gate(mut self, gate: Arc<HybridEgressGate>) -> Self {
        pipeline_mut(&mut self.pipeline).hybrid_gate = Some(gate);
        self
    }

    /// Returns admission/rejection statistics.
    pub fn stats(&self) -> CollectorStats {
        self.pipeline.stats()
    }

    /// Returns the currently bound local socket address if running.
    pub async fn local_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.lock().await
    }

    /// Binds TCP listener, enforces mandatory mTLS, and spawns the Syslog accept loop.
    pub async fn start(&self) -> Result<SocketAddr, IngestError> {
        self.config.validate()?;
        let acceptor = prepare_mtls_listener(
            &self.config.server_cert_pem,
            &self.config.server_key_pem,
            &self.config.client_ca_pem,
        )?;
        let listener = TcpListener::bind(self.config.bind_addr).await?;
        let local_addr = listener.local_addr()?;
        *self.bound_addr.lock().await = Some(local_addr);

        let pipeline = Arc::clone(&self.pipeline);
        let source_instance = self.config.source_instance.clone();
        let tenant_scope = self.config.tenant_scope.clone();
        let max_line_bytes = self.config.max_line_bytes;

        let (shutdown_tx, handle) = spawn_mtls_tcp_server(
            listener,
            acceptor,
            pipeline.clone(),
            move |tls_stream, pipe| {
                let source_instance = source_instance.clone();
                let tenant_scope = tenant_scope.clone();
                async move {
                    serve_syslog_tls_stream(
                        tls_stream,
                        pipe,
                        source_instance,
                        tenant_scope,
                        max_line_bytes,
                    )
                    .await;
                }
            },
        );
        pipeline.set_healthy(true);
        self.task.store(shutdown_tx, handle).await?;
        Ok(local_addr)
    }

    /// Gracefully stops the Syslog listener.
    pub async fn stop(&self) {
        self.task.stop(&self.pipeline).await;
        *self.bound_addr.lock().await = None;
    }
}

impl Drop for TlsSyslogReceiver {
    fn drop(&mut self) {
        self.task.signal_drop();
    }
}

impl TelemetrySource for TlsSyslogReceiver {
    fn source_kind(&self) -> SourceKind {
        SourceKind::Syslog
    }

    fn source_instance(&self) -> &str {
        &self.config.source_instance
    }

    fn poll_batch(
        &self,
        max_events: usize,
    ) -> BoxFuture<'_, Result<Vec<EventEnvelope>, CoreError>> {
        Box::pin(async move {
            self.pipeline
                .poll_batch(max_events, "TLS Syslog receiver is not running")
                .await
        })
    }

    fn health_status(&self) -> BoxFuture<'_, Result<bool, CoreError>> {
        Box::pin(async move { Ok(self.pipeline.is_healthy()) })
    }
}

async fn serve_syslog_tls_stream(
    tls: TlsStream<TcpStream>,
    pipeline: Arc<CollectorPipeline>,
    source_instance: String,
    tenant_scope: String,
    max_line_bytes: usize,
) {
    let mut reader = BufReader::new(tls);
    loop {
        match read_syslog_frame(&mut reader, max_line_bytes).await {
            Ok(Some(frame)) => {
                if frame.iter().all(|b| b.is_ascii_whitespace()) {
                    continue;
                }
                let Ok(text) = std::str::from_utf8(&frame) else {
                    pipeline.inc_parse_err();
                    continue;
                };
                match parse_syslog_message(text, &source_instance, &tenant_scope, Utc::now()) {
                    Ok(env) => {
                        let _ = pipeline.ingest_envelope(env, &frame).await;
                    }
                    Err(_) => {
                        pipeline.inc_parse_err();
                    }
                }
            }
            Ok(None) => break,
            Err(IngestError::FrameTooLarge { .. }) => {
                pipeline.inc_oversized();
                break;
            }
            Err(_) => {
                pipeline.inc_parse_err();
                break;
            }
        }
    }
}

async fn read_syslog_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_line_bytes: usize,
) -> Result<Option<Vec<u8>>, IngestError> {
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            return Ok(None);
        }
        let first = buf[0];
        if first == b'\r' || first == b'\n' {
            reader.consume(1);
            continue;
        }
        if first.is_ascii_digit() {
            // RFC 5425 octet counting: `<len> <msg>`
            let mut len_bytes = Vec::with_capacity(12);
            loop {
                let slice = reader.fill_buf().await?;
                if slice.is_empty() {
                    return Err(IngestError::Connector(
                        "unexpected EOF inside RFC 5425 length prefix".to_owned(),
                    ));
                }
                if let Some(sp_idx) = slice.iter().position(|&b| b == b' ') {
                    len_bytes.extend_from_slice(&slice[..sp_idx]);
                    reader.consume(sp_idx + 1);
                    break;
                }
                len_bytes.extend_from_slice(slice);
                let consumed = slice.len();
                reader.consume(consumed);
                if len_bytes.len() > 16 {
                    return Err(IngestError::Connector(
                        "malformed RFC 5425 length prefix".to_owned(),
                    ));
                }
            }
            let len_str = std::str::from_utf8(&len_bytes)
                .map_err(|_| IngestError::Connector("non-UTF8 RFC 5425 length".to_owned()))?;
            let frame_len: usize = len_str
                .parse()
                .map_err(|_| IngestError::Connector("invalid RFC 5425 length".to_owned()))?;
            check_frame_bytes(frame_len, max_line_bytes)?;
            let mut frame = vec![0u8; frame_len];
            tokio::io::AsyncReadExt::read_exact(reader, &mut frame).await?;
            return Ok(Some(frame));
        }
        return read_bounded_line(reader, max_line_bytes).await;
    }
}

fn parse_syslog_message(
    raw: &str,
    source_instance: &str,
    tenant_scope: &str,
    ingest_ts: DateTime<Utc>,
) -> Result<EventEnvelope, IngestError> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix('<')
        .ok_or_else(|| IngestError::Connector("syslog missing `<PRI>`".to_owned()))?;
    let (pri_str, after_pri) = rest
        .split_once('>')
        .ok_or_else(|| IngestError::Connector("syslog missing `>` after PRI".to_owned()))?;
    let pri: u8 = pri_str
        .parse()
        .map_err(|_| IngestError::Connector("invalid syslog PRI".to_owned()))?;
    let severity = syslog_severity_from_pri(pri);

    if let Some(after_ver) = after_pri.strip_prefix("1 ") {
        parse_rfc5424(
            after_ver,
            severity,
            source_instance,
            tenant_scope,
            ingest_ts,
        )
    } else {
        parse_rfc3164(
            after_pri,
            severity,
            source_instance,
            tenant_scope,
            ingest_ts,
        )
    }
}

fn syslog_severity_from_pri(pri: u8) -> Severity {
    match pri % 8 {
        0..=2 => Severity::Critical,
        3 => Severity::High,
        4 => Severity::Medium,
        5 => Severity::Low,
        _ => Severity::Info,
    }
}

fn parse_rfc5424(
    after_ver: &str,
    severity: Severity,
    source_instance: &str,
    tenant_scope: &str,
    ingest_ts: DateTime<Utc>,
) -> Result<EventEnvelope, IngestError> {
    let mut parts = after_ver.splitn(6, ' ');
    let ts_str = parts
        .next()
        .ok_or_else(|| IngestError::Connector("RFC 5424 missing timestamp".to_owned()))?;
    let host_str = parts
        .next()
        .ok_or_else(|| IngestError::Connector("RFC 5424 missing hostname".to_owned()))?;
    let app_str = parts
        .next()
        .ok_or_else(|| IngestError::Connector("RFC 5424 missing app-name".to_owned()))?;
    let proc_str = parts
        .next()
        .ok_or_else(|| IngestError::Connector("RFC 5424 missing procid".to_owned()))?;
    let msgid_str = parts
        .next()
        .ok_or_else(|| IngestError::Connector("RFC 5424 missing msgid".to_owned()))?;
    let sd_and_msg = parts.next().unwrap_or("-");

    let source_ts = if ts_str == "-" {
        ingest_ts
    } else {
        parse_rfc3339_flex(ts_str)?
    };
    let host_id = (host_str != "-").then(|| host_str.to_owned());
    let app_name = (app_str != "-").then(|| app_str.to_owned());
    let pid = (proc_str != "-")
        .then(|| proc_str.parse::<u32>().ok())
        .flatten();
    let msgid = (msgid_str != "-").then(|| msgid_str.to_owned());

    let (sd_params, msg_body) = split_rfc5424_structured_data(sd_and_msg);
    let network_tuple = extract_network_from_sd(&sd_params);

    let mut extra = EntityExtractionInput::default();
    if let Some(id) = msgid {
        extra.rule_ids.push(id);
    } else if let Some(app) = &app_name {
        extra.rule_ids.push(app.clone());
    }
    if let Some(user) = sd_params
        .get("user")
        .or_else(|| sd_params.get("username"))
        .or_else(|| sd_params.get("srcuser"))
    {
        extra.users.push(user.clone());
    }
    if let Some(hash) = sd_params.get("sha256") {
        extra.file_hashes.push(hash.clone());
    }
    let mut mitre_tactics = Vec::new();
    for key in ["mitre", "tactic", "technique"] {
        if let Some(v) = sd_params.get(key) {
            for part in v.split(',') {
                let t = part.trim();
                if !t.is_empty() {
                    mitre_tactics.push(t.to_owned());
                }
            }
        }
    }

    let process_ctx = pid.map(|p| ProcessContext {
        pid: p,
        ppid: None,
        exe: app_name.unwrap_or_else(|| "syslog".to_owned()),
        cmdline: (!msg_body.trim().is_empty()).then(|| msg_body.trim().to_owned()),
        uid: None,
        sha256: sd_params.get("sha256").cloned(),
    });

    normalize_event(NormalizationInput {
        ingest_ts,
        source_ts,
        source_kind: SourceKind::Syslog,
        source_instance: source_instance.to_owned(),
        host_id,
        tenant_scope: tenant_scope.to_owned(),
        severity,
        confidence: 0.85,
        network_tuple,
        process_ctx,
        mitre_tactics,
        extraction: extra,
        raw_ref: None,
        trace_id: sd_params.get("trace_id").cloned(),
        span_id: sd_params.get("span_id").cloned(),
        redaction_state: RedactionState::RawLocal,
    })
}

fn split_rfc5424_structured_data(sd_and_msg: &str) -> (BTreeMap<String, String>, &str) {
    let mut params = BTreeMap::new();
    let trimmed = sd_and_msg.trim_start();
    if let Some(after_nil) = trimmed.strip_prefix('-') {
        return (params, after_nil.trim_start());
    }
    if !trimmed.starts_with('[') {
        return (params, trimmed);
    }

    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i] == b'[' {
        i += 1;
        let start = i;
        let mut in_quotes = false;
        let mut escaped = false;
        let mut end = None;
        while i < bytes.len() {
            let b = bytes[i];
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = !in_quotes;
            } else if b == b']' && !in_quotes {
                end = Some(i);
                i += 1;
                break;
            }
            i += 1;
        }
        let Some(elem_end) = end else {
            break;
        };
        parse_sd_element(&trimmed[start..elem_end], &mut params);
        if i + 1 < bytes.len() && bytes[i] == b' ' && bytes[i + 1] == b'[' {
            i += 1;
        }
    }
    let msg = trimmed[i..].trim_start();
    (params, msg)
}

fn parse_sd_element(elem: &str, out: &mut BTreeMap<String, String>) {
    let Some((_, rest)) = elem.split_once(' ') else {
        return;
    };
    let mut cur = rest.trim_start();
    while !cur.is_empty() {
        let Some((key, after_eq)) = cur.split_once('=') else {
            break;
        };
        let key = key.trim().to_ascii_lowercase();
        let after_quote = after_eq.trim_start();
        let Some(inner) = after_quote.strip_prefix('"') else {
            break;
        };
        let mut val = String::new();
        let mut escaped = false;
        let mut consumed = None;
        for (idx, ch) in inner.char_indices() {
            if escaped {
                val.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                consumed = Some(idx + 1);
                break;
            } else {
                val.push(ch);
            }
        }
        let Some(end_idx) = consumed else {
            break;
        };
        if !key.is_empty() && !val.is_empty() {
            out.insert(key, val);
        }
        cur = inner[end_idx..].trim_start();
    }
}

fn parse_rfc3164(
    after_pri: &str,
    severity: Severity,
    source_instance: &str,
    tenant_scope: &str,
    ingest_ts: DateTime<Utc>,
) -> Result<EventEnvelope, IngestError> {
    let trimmed = after_pri.trim_start();
    let (ts_slice, after_ts) = split_rfc3164_timestamp_prefix(trimmed)?;
    let source_ts = parse_rfc3164_timestamp(ts_slice, ingest_ts)?;
    let rest = after_ts.trim_start();
    let (host_str, tag_and_msg) = rest
        .split_once(' ')
        .ok_or_else(|| IngestError::Connector("RFC 3164 missing hostname".to_owned()))?;

    let (tag, msg_body) = match tag_and_msg.split_once(": ") {
        Some((t, m)) => (t.trim(), m.trim()),
        None => match tag_and_msg.split_once(':') {
            Some((t, m)) => (t.trim(), m.trim()),
            None => ("syslog", tag_and_msg.trim()),
        },
    };
    let (app_name, pid) = parse_syslog_tag(tag);
    let process_ctx = pid.map(|p| ProcessContext {
        pid: p,
        ppid: None,
        exe: app_name.clone(),
        cmdline: (!msg_body.is_empty()).then(|| msg_body.to_owned()),
        uid: None,
        sha256: None,
    });

    normalize_event(NormalizationInput {
        ingest_ts,
        source_ts,
        source_kind: SourceKind::Syslog,
        source_instance: source_instance.to_owned(),
        host_id: Some(host_str.to_owned()),
        tenant_scope: tenant_scope.to_owned(),
        severity,
        confidence: 0.8,
        network_tuple: None,
        process_ctx,
        mitre_tactics: Vec::new(),
        extraction: EntityExtractionInput {
            rule_ids: vec![app_name],
            ..EntityExtractionInput::default()
        },
        raw_ref: None,
        trace_id: None,
        span_id: None,
        redaction_state: RedactionState::RawLocal,
    })
}

fn split_rfc3164_timestamp_prefix(input: &str) -> Result<(&str, &str), IngestError> {
    let mut idx = 0usize;
    let bytes = input.as_bytes();
    for token_idx in 0..3 {
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        let start = idx;
        while idx < bytes.len() && !bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx == start {
            return Err(IngestError::Connector(format!(
                "RFC 3164 timestamp missing token {token_idx}"
            )));
        }
    }
    Ok((&input[..idx], &input[idx..]))
}

fn parse_rfc3164_timestamp(
    raw: &str,
    ingest_ts: DateTime<Utc>,
) -> Result<DateTime<Utc>, IngestError> {
    let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let candidate = format!("{} {normalized}", ingest_ts.year());
    let naive = NaiveDateTime::parse_from_str(&candidate, "%Y %b %d %H:%M:%S")
        .map_err(|e| IngestError::Connector(format!("invalid RFC 3164 timestamp `{raw}`: {e}")))?;
    let mut dt = naive.and_utc();
    if dt - ingest_ts > TimeDelta::days(180) {
        let prev_year = format!("{} {normalized}", ingest_ts.year() - 1);
        if let Ok(prev_naive) = NaiveDateTime::parse_from_str(&prev_year, "%Y %b %d %H:%M:%S") {
            dt = prev_naive.and_utc();
        }
    }
    Ok(dt)
}

fn parse_syslog_tag(tag: &str) -> (String, Option<u32>) {
    if let Some((app, rest)) = tag.split_once('[')
        && let Some(pid_str) = rest.strip_suffix(']')
        && let Ok(pid) = pid_str.parse::<u32>()
    {
        return (app.trim().to_owned(), Some(pid));
    }
    (tag.trim().to_owned(), None)
}

fn extract_network_from_sd(sd: &BTreeMap<String, String>) -> Option<NetworkTuple> {
    let src_ip: IpAddr = sd
        .get("src_ip")
        .or_else(|| sd.get("srcip"))
        .or_else(|| sd.get("source_ip"))
        .and_then(|s| s.parse().ok())?;
    let dst_ip: IpAddr = sd
        .get("dst_ip")
        .or_else(|| sd.get("dstip"))
        .or_else(|| sd.get("dest_ip"))
        .and_then(|s| s.parse().ok())?;
    Some(NetworkTuple {
        src_ip,
        src_port: sd
            .get("src_port")
            .or_else(|| sd.get("srcport"))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
        dst_ip,
        dst_port: sd
            .get("dst_port")
            .or_else(|| sd.get("dstport"))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
        proto: sd
            .get("proto")
            .or_else(|| sd.get("protocol"))
            .cloned()
            .unwrap_or_else(|| "unknown".to_owned()),
        flow_id: sd.get("flow_id").cloned(),
    })
}

/// Configuration for [`WebhookOcsfReceiver`].
#[derive(Debug, Clone)]
pub struct WebhookOcsfConfig {
    pub bind_addr: SocketAddr,
    pub source_instance: String,
    pub tenant_scope: String,
    pub server_cert_pem: Vec<u8>,
    pub server_key_pem: Vec<u8>,
    pub client_ca_pem: Vec<u8>,
    pub hmac_secret: Vec<u8>,
    pub max_frame_bytes: usize,
    pub profile: Option<ConnectorProfile>,
}

impl WebhookOcsfConfig {
    /// Validates webhook config, mandatory mTLS materials, and HMAC secret.
    pub fn validate(&self) -> Result<(), IngestError> {
        require_non_blank_field("source_instance", &self.source_instance)?;
        require_non_blank_field("tenant_scope", &self.tenant_scope)?;
        if self.hmac_secret.is_empty() {
            return Err(IngestError::Validation {
                field: "hmac_secret".to_owned(),
                reason: "must not be empty".to_owned(),
            });
        }
        if self.max_frame_bytes == 0 {
            return Err(IngestError::Validation {
                field: "max_frame_bytes".to_owned(),
                reason: "must be positive".to_owned(),
            });
        }
        if let Some(p) = &self.profile {
            p.validate()?;
        }
        validate_mtls_materials(
            &self.server_cert_pem,
            &self.server_key_pem,
            &self.client_ca_pem,
        )
    }
}

#[derive(Clone)]
struct WebhookHandlerState {
    pipeline: Arc<CollectorPipeline>,
    hmac_secret: Arc<Vec<u8>>,
    source_instance: String,
    tenant_scope: String,
    max_frame_bytes: usize,
    mapper: Option<DeclarativeMapper>,
}

/// Mandatory-mTLS + constant-time HMAC-SHA256 `axum` HTTPS receiver for OCSF & ECS webhooks.
pub struct WebhookOcsfReceiver {
    config: WebhookOcsfConfig,
    pipeline: Arc<CollectorPipeline>,
    bound_addr: Mutex<Option<SocketAddr>>,
    task: TaskHandleSlot,
}

impl WebhookOcsfReceiver {
    /// Creates a new disconnected `WebhookOcsfReceiver`.
    pub fn new(config: WebhookOcsfConfig) -> Self {
        let instance = config.source_instance.clone();
        Self {
            config,
            pipeline: Arc::new(CollectorPipeline::new(instance)),
            bound_addr: Mutex::new(None),
            task: TaskHandleSlot::new(),
        }
    }

    /// Attaches an `ArtifactVault` to persist raw webhook event payloads (`raw_ref`).
    pub fn with_vault(mut self, vault: Arc<dyn ArtifactVault>) -> Self {
        pipeline_mut(&mut self.pipeline).vault = Some(vault);
        self
    }

    /// Attaches an `EventBus` to publish normalized OCSF/ECS events.
    pub fn with_bus(mut self, bus: Arc<dyn EventBus>) -> Self {
        pipeline_mut(&mut self.pipeline).bus = Some(bus);
        self
    }

    /// Attaches a `SourceRateLimiter` enforcing `ING-03` priority shedding.
    pub fn with_rate_limiter(mut self, limiter: Arc<SourceRateLimiter>) -> Self {
        pipeline_mut(&mut self.pipeline).rate_limiter = Some(limiter);
        self
    }

    /// Attaches a `HybridEgressGate` for `HybridEdgeCloud` PII scrubbing.
    pub fn with_hybrid_egress_gate(mut self, gate: Arc<HybridEgressGate>) -> Self {
        pipeline_mut(&mut self.pipeline).hybrid_gate = Some(gate);
        self
    }

    /// Returns admission/rejection statistics.
    pub fn stats(&self) -> CollectorStats {
        self.pipeline.stats()
    }

    /// Returns the bound HTTPS mTLS socket address when running.
    pub async fn local_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.lock().await
    }

    /// Builds the `axum::Router` handling HMAC-authenticated `POST /v1/ingest` batches.
    pub fn router(&self) -> Router {
        let state = WebhookHandlerState {
            pipeline: Arc::clone(&self.pipeline),
            hmac_secret: Arc::new(self.config.hmac_secret.clone()),
            source_instance: self.config.source_instance.clone(),
            tenant_scope: self.config.tenant_scope.clone(),
            max_frame_bytes: self.config.max_frame_bytes,
            mapper: self.config.profile.clone().map(DeclarativeMapper::new),
        };
        Router::new()
            .route("/v1/ingest", post(handle_webhook_ingest))
            .layer(DefaultBodyLimit::max(
                self.config.max_frame_bytes.saturating_add(1024),
            ))
            .with_state(state)
    }

    /// Starts the mandatory-mTLS `axum` HTTPS server on `bind_addr`.
    pub async fn start(&self) -> Result<SocketAddr, IngestError> {
        self.config.validate()?;
        let acceptor = prepare_mtls_listener(
            &self.config.server_cert_pem,
            &self.config.server_key_pem,
            &self.config.client_ca_pem,
        )?;
        let tcp_listener = TcpListener::bind(self.config.bind_addr).await?;
        let local_addr = tcp_listener.local_addr()?;
        *self.bound_addr.lock().await = Some(local_addr);

        let router = self.router();
        let pipeline = Arc::clone(&self.pipeline);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let mtls_listener = MtlsAxumListener::spawn(
            tcp_listener,
            acceptor,
            local_addr,
            pipeline.clone(),
            shutdown_rx.clone(),
        );

        pipeline.set_healthy(true);
        let handle = tokio::spawn(async move {
            let _ = axum::serve(mtls_listener, router)
                .with_graceful_shutdown(async move {
                    while !*shutdown_rx.borrow() {
                        if shutdown_rx.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await;
            pipeline.set_healthy(false);
        });

        self.task.store(shutdown_tx, handle).await?;
        Ok(local_addr)
    }

    /// Gracefully stops the webhook HTTPS server.
    pub async fn stop(&self) {
        self.task.stop(&self.pipeline).await;
        *self.bound_addr.lock().await = None;
    }
}

impl Drop for WebhookOcsfReceiver {
    fn drop(&mut self) {
        self.task.signal_drop();
    }
}

impl TelemetrySource for WebhookOcsfReceiver {
    fn source_kind(&self) -> SourceKind {
        self.config
            .profile
            .as_ref()
            .map_or(SourceKind::Ocsf, |p| p.source_kind.clone())
    }

    fn source_instance(&self) -> &str {
        &self.config.source_instance
    }

    fn poll_batch(
        &self,
        max_events: usize,
    ) -> BoxFuture<'_, Result<Vec<EventEnvelope>, CoreError>> {
        Box::pin(async move {
            self.pipeline
                .poll_batch(max_events, "Webhook OCSF/ECS receiver is not running")
                .await
        })
    }

    fn health_status(&self) -> BoxFuture<'_, Result<bool, CoreError>> {
        Box::pin(async move { Ok(self.pipeline.is_healthy()) })
    }
}

struct MtlsAxumListener {
    rx: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    local_addr: SocketAddr,
}

impl MtlsAxumListener {
    fn spawn(
        listener: TcpListener,
        acceptor: TlsAcceptor,
        local_addr: SocketAddr,
        pipeline: Arc<CollectorPipeline>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Self {
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(async move {
            loop {
                let (tcp, peer_addr) = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    res = listener.accept() => match res {
                        Ok(pair) => pair,
                        Err(_) => continue,
                    }
                };
                let acc = acceptor.clone();
                let tx_conn = tx.clone();
                let pipe = pipeline.clone();
                tokio::spawn(async move {
                    match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acc.accept(tcp)).await {
                        Ok(Ok(tls_stream)) => {
                            let _ = tx_conn.send((tls_stream, peer_addr)).await;
                        }
                        Ok(Err(err)) => {
                            tracing::warn!(%peer_addr, "rejected webhook mTLS connection: {err}");
                            pipe.inc_tls_err();
                        }
                        Err(_) => {
                            tracing::warn!(%peer_addr, "webhook mTLS handshake timed out");
                            pipe.inc_tls_err();
                        }
                    }
                });
            }
        });
        Self { rx, local_addr }
    }
}

impl AxumListener for MtlsAxumListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(pair) => pair,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}

async fn handle_webhook_ingest(
    State(state): State<WebhookHandlerState>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    if body.len() > state.max_frame_bytes {
        state.pipeline.inc_oversized();
        return StatusCode::PAYLOAD_TOO_LARGE;
    }

    let Some(sig_val) = headers
        .get("x-ikshaka-signature")
        .and_then(|v| v.to_str().ok())
    else {
        state.pipeline.inc_auth_err();
        return StatusCode::UNAUTHORIZED;
    };

    if !sig_val.trim().starts_with("sha256=")
        || verify_hmac_sha256_signature(&state.hmac_secret, &body, sig_val).is_err()
    {
        state.pipeline.inc_auth_err();
        return StatusCode::UNAUTHORIZED;
    }

    let Ok(items) = extract_webhook_event_items(&body) else {
        state.pipeline.inc_parse_err();
        return StatusCode::BAD_REQUEST;
    };
    if items.is_empty() {
        state.pipeline.inc_parse_err();
        return StatusCode::BAD_REQUEST;
    }

    let ingest_ts = Utc::now();
    for item in items {
        let raw_item = serde_json::to_vec(&item).unwrap_or_else(|_| body.to_vec());
        let parsed = match &state.mapper {
            Some(mapper) => mapper.normalize_value(&item, ingest_ts),
            None => normalize_ocsf_or_ecs_value(
                &item,
                &state.source_instance,
                &state.tenant_scope,
                None,
                ingest_ts,
            ),
        };
        match parsed {
            Ok(env) => {
                let _ = state.pipeline.ingest_envelope(env, &raw_item).await;
            }
            Err(_) => {
                state.pipeline.inc_parse_err();
            }
        }
    }

    StatusCode::ACCEPTED
}

fn extract_webhook_event_items(body: &[u8]) -> Result<Vec<Value>, IngestError> {
    if let Ok(val) = serde_json::from_slice::<Value>(body) {
        return Ok(match val {
            Value::Array(items) => items,
            Value::Object(ref map) => {
                for wrapper_key in ["events", "records", "items"] {
                    if let Some(Value::Array(items)) = map.get(wrapper_key) {
                        return Ok(items.clone());
                    }
                }
                vec![val]
            }
            _ => {
                return Err(IngestError::Connector(
                    "webhook payload must be JSON object or array".to_owned(),
                ));
            }
        });
    }

    // Fallback: newline-delimited JSON
    let text = std::str::from_utf8(body)
        .map_err(|_| IngestError::Connector("non-UTF8 webhook payload".to_owned()))?;
    let mut items = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let val: Value = serde_json::from_str(line)
            .map_err(|e| IngestError::Connector(format!("invalid webhook NDJSON line: {e}")))?;
        items.push(val);
    }
    Ok(items)
}

fn normalize_ocsf_or_ecs_value(
    val: &Value,
    source_instance: &str,
    tenant_scope: &str,
    fallback_kind: Option<SourceKind>,
    ingest_ts: DateTime<Utc>,
) -> Result<EventEnvelope, IngestError> {
    if is_ocsf_payload(val) {
        return normalize_ocsf_value(val, source_instance, tenant_scope, ingest_ts);
    }
    normalize_ecs_or_generic_value(
        val,
        source_instance,
        tenant_scope,
        fallback_kind.unwrap_or(SourceKind::Webhook),
        ingest_ts,
    )
}

fn is_ocsf_payload(val: &Value) -> bool {
    val.get("class_uid").is_some()
        || val.get("category_uid").is_some()
        || val.get("severity_id").is_some()
        || val.get("finding_info").is_some()
        || val.get("src_endpoint").is_some()
}

fn normalize_ocsf_value(
    val: &Value,
    source_instance: &str,
    tenant_scope: &str,
    ingest_ts: DateTime<Utc>,
) -> Result<EventEnvelope, IngestError> {
    let source_ts = lookup_json_path(val, "time")
        .or_else(|| lookup_json_path(val, "metadata.logged_time"))
        .or_else(|| lookup_json_path(val, "start_time"))
        .map(|raw| parse_flexible_timestamp(raw, "time"))
        .transpose()?
        .unwrap_or(ingest_ts);

    let severity = extract_string(val, "severity")
        .and_then(|s| parse_severity(&s))
        .or_else(|| {
            extract_u32(val, "severity_id").map(|id| match id {
                5 | 6 => Severity::Critical,
                4 => Severity::High,
                3 => Severity::Medium,
                2 => Severity::Low,
                _ => Severity::Info,
            })
        })
        .unwrap_or(Severity::Info);

    let host_id = extract_string(val, "device.hostname")
        .or_else(|| extract_string(val, "device.name"))
        .or_else(|| extract_string(val, "device.uid"));

    let process_ctx = extract_ocsf_process(val);
    let network_tuple = extract_network_tuple(
        val,
        &NetworkMappings {
            src_ip_path: Some("src_endpoint.ip".to_owned()),
            src_port_path: Some("src_endpoint.port".to_owned()),
            dst_ip_path: Some("dst_endpoint.ip".to_owned()),
            dst_port_path: Some("dst_endpoint.port".to_owned()),
            proto_path: Some("connection_info.protocol_name".to_owned()),
            flow_id_path: Some("connection_info.uid".to_owned()),
        },
    );

    let mut extra = EntityExtractionInput::default();
    if let Some(u) =
        extract_string(val, "actor.user.name").or_else(|| extract_string(val, "process.user.name"))
    {
        extra.users.push(u);
    }
    for dpath in ["dst_endpoint.hostname", "query.hostname"] {
        if let Some(d) = extract_string(val, dpath) {
            extra.domains.push(d);
        }
    }
    if let Some(r) = extract_string(val, "finding_info.uid")
        .or_else(|| extract_string(val, "finding_info.title"))
        .or_else(|| extract_string(val, "analytic.name"))
    {
        extra.rule_ids.push(r);
    }

    let mut mitre_raw = Vec::new();
    if let Some(Value::Array(attacks)) = val.get("attacks") {
        for atk in attacks {
            for mpath in [
                "tactic.uid",
                "tactic.name",
                "technique.uid",
                "technique.name",
            ] {
                if let Some(s) = extract_string(atk, mpath) {
                    mitre_raw.push(s);
                }
            }
        }
    }

    normalize_event(NormalizationInput {
        ingest_ts,
        source_ts,
        source_kind: SourceKind::Ocsf,
        source_instance: source_instance.to_owned(),
        host_id,
        tenant_scope: tenant_scope.to_owned(),
        severity,
        confidence: 0.9,
        network_tuple,
        process_ctx,
        mitre_tactics: mitre_raw,
        extraction: extra,
        raw_ref: None,
        trace_id: extract_string(val, "metadata.correlation_uid"),
        span_id: None,
        redaction_state: RedactionState::RawLocal,
    })
}

fn extract_ocsf_process(val: &Value) -> Option<ProcessContext> {
    let pid = extract_u32(val, "process.pid")?;
    let exe =
        extract_string(val, "process.file.path").or_else(|| extract_string(val, "process.name"))?;
    let sha256 = lookup_json_path(val, "process.file.hashes").and_then(|v| match v {
        Value::Array(items) => items.iter().find_map(|h| {
            let alg = extract_string(h, "algorithm").unwrap_or_default();
            let alg_id = extract_u32(h, "algorithm_id");
            if alg.eq_ignore_ascii_case("sha-256")
                || alg.eq_ignore_ascii_case("sha256")
                || alg_id == Some(3)
            {
                extract_string(h, "value")
            } else {
                None
            }
        }),
        _ => extract_string(val, "process.file.hashes.sha256"),
    });
    Some(ProcessContext {
        pid,
        ppid: extract_u32(val, "process.parent_process.pid"),
        exe,
        cmdline: extract_string(val, "process.cmd_line"),
        uid: extract_u32(val, "process.user.uid"),
        sha256,
    })
}

fn normalize_ecs_or_generic_value(
    val: &Value,
    source_instance: &str,
    tenant_scope: &str,
    source_kind: SourceKind,
    ingest_ts: DateTime<Utc>,
) -> Result<EventEnvelope, IngestError> {
    let source_ts = lookup_json_path(val, "@timestamp")
        .or_else(|| lookup_json_path(val, "event.created"))
        .or_else(|| lookup_json_path(val, "timestamp"))
        .or_else(|| lookup_json_path(val, "time"))
        .map(|raw| parse_flexible_timestamp(raw, "timestamp"))
        .transpose()?
        .unwrap_or(ingest_ts);

    let severity = extract_string(val, "event.severity")
        .or_else(|| extract_string(val, "severity"))
        .or_else(|| extract_string(val, "log.level"))
        .or_else(|| extract_string(val, "rule.severity"))
        .and_then(|s| parse_severity(&s))
        .or_else(|| {
            extract_u32(val, "event.risk_score").map(|score| match score {
                80.. => Severity::Critical,
                60..=79 => Severity::High,
                40..=59 => Severity::Medium,
                20..=39 => Severity::Low,
                _ => Severity::Info,
            })
        })
        .unwrap_or(Severity::Info);

    let host_id = extract_string(val, "host.hostname")
        .or_else(|| extract_string(val, "host.name"))
        .or_else(|| extract_string(val, "host.id"))
        .or_else(|| extract_string(val, "hostname"));

    let process_ctx = extract_u32(val, "process.pid").and_then(|pid| {
        let exe = extract_string(val, "process.executable")
            .or_else(|| extract_string(val, "process.name"))?;
        Some(ProcessContext {
            pid,
            ppid: extract_u32(val, "process.parent.pid"),
            exe,
            cmdline: extract_string(val, "process.command_line")
                .or_else(|| extract_string(val, "process.cmdline")),
            uid: extract_u32(val, "user.id"),
            sha256: extract_string(val, "process.hash.sha256"),
        })
    });

    let network_tuple = extract_network_tuple(
        val,
        &NetworkMappings {
            src_ip_path: Some("source.ip".to_owned()),
            src_port_path: Some("source.port".to_owned()),
            dst_ip_path: Some("destination.ip".to_owned()),
            dst_port_path: Some("destination.port".to_owned()),
            proto_path: Some("network.transport".to_owned()),
            flow_id_path: Some("event.id".to_owned()),
        },
    );

    let mut extra = EntityExtractionInput::default();
    if let Some(u) = extract_string(val, "user.name") {
        extra.users.push(u);
    }
    for dpath in ["destination.domain", "dns.question.name", "url.domain"] {
        if let Some(d) = extract_string(val, dpath) {
            extra.domains.push(d);
        }
    }
    for hpath in ["file.hash.sha256", "process.hash.sha256"] {
        if let Some(h) = extract_string(val, hpath) {
            extra.file_hashes.push(h);
        }
    }
    if let Some(r) = extract_string(val, "rule.id").or_else(|| extract_string(val, "rule.name")) {
        extra.rule_ids.push(r);
    }

    let mut mitre_raw = Vec::new();
    for mpath in [
        "threat.tactic.id",
        "threat.tactic.name",
        "threat.technique.id",
        "threat.technique.subtechnique.id",
    ] {
        if let Some(v) = lookup_json_path(val, mpath) {
            collect_strings_from_value(v, &mut mitre_raw);
        }
    }

    normalize_event(NormalizationInput {
        ingest_ts,
        source_ts,
        source_kind,
        source_instance: source_instance.to_owned(),
        host_id,
        tenant_scope: tenant_scope.to_owned(),
        severity,
        confidence: 0.85,
        network_tuple,
        process_ctx,
        mitre_tactics: mitre_raw,
        extraction: extra,
        raw_ref: None,
        trace_id: extract_string(val, "trace.id"),
        span_id: extract_string(val, "span.id"),
        redaction_state: RedactionState::RawLocal,
    })
}

fn parse_flexible_timestamp(raw: &Value, path: &str) -> Result<DateTime<Utc>, IngestError> {
    match raw {
        Value::String(s) => {
            if let Ok(dt) = parse_rfc3339_flex(s) {
                return Ok(dt);
            }
            if let Ok(n) = s.trim().parse::<i64>() {
                return timestamp_from_epoch_auto(n, path);
            }
            Err(IngestError::Connector(format!(
                "invalid timestamp string `{s}` on `{path}`"
            )))
        }
        Value::Number(n) => {
            let num = n
                .as_i64()
                .ok_or_else(|| IngestError::Connector(format!("non-integer timestamp `{path}`")))?;
            timestamp_from_epoch_auto(num, path)
        }
        _ => Err(IngestError::Connector(format!(
            "unsupported timestamp type on `{path}`"
        ))),
    }
}

fn timestamp_from_epoch_auto(val: i64, path: &str) -> Result<DateTime<Utc>, IngestError> {
    if val.abs() >= 1_000_000_000_000_000 {
        Ok(DateTime::from_timestamp_nanos(val))
    } else if val.abs() >= 1_000_000_000_000 {
        DateTime::from_timestamp_millis(val).ok_or_else(|| {
            IngestError::Connector(format!("out-of-range millis `{val}` on `{path}`"))
        })
    } else {
        DateTime::from_timestamp(val, 0)
            .ok_or_else(|| IngestError::Connector(format!("out-of-range secs `{val}` on `{path}`")))
    }
}

/// Returns the current process effective Unix UID via an exclusive probe file's metadata.
#[cfg(unix)]
pub fn current_unix_uid() -> Result<u32, IngestError> {
    let probe_path = std::env::temp_dir().join(format!(
        "ikshaka-uid-probe-{}-{}",
        std::process::id(),
        uuid::Uuid::now_v7()
    ));
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&probe_path)?;
    let uid_res = file.metadata().map(|m| m.uid());
    drop(file);
    let _ = fs::remove_file(&probe_path);
    Ok(uid_res?)
}

/// Configuration for [`UdsCollectorReceiver`] (`#[cfg(unix)]`).
#[cfg(unix)]
#[derive(Debug, Clone)]
pub struct UdsCollectorConfig {
    pub socket_path: PathBuf,
    pub source_instance: String,
    pub tenant_scope: String,
    pub allowed_uids: Vec<u32>,
    pub profile: Option<ConnectorProfile>,
    pub max_line_bytes: usize,
}

#[cfg(unix)]
impl UdsCollectorConfig {
    /// Validates UDS collector path, allowed UIDs, and line budget.
    pub fn validate(&self) -> Result<(), IngestError> {
        require_non_blank_field("source_instance", &self.source_instance)?;
        require_non_blank_field("tenant_scope", &self.tenant_scope)?;
        if self.socket_path.as_os_str().is_empty() {
            return Err(IngestError::Validation {
                field: "socket_path".to_owned(),
                reason: "must not be empty".to_owned(),
            });
        }
        if self.allowed_uids.is_empty() {
            return Err(IngestError::Validation {
                field: "allowed_uids".to_owned(),
                reason: "allowed_uids must contain at least one authorized UID".to_owned(),
            });
        }
        if self.max_line_bytes == 0 {
            return Err(IngestError::Validation {
                field: "max_line_bytes".to_owned(),
                reason: "must be positive".to_owned(),
            });
        }
        if let Some(p) = &self.profile {
            p.validate()?;
        }
        Ok(())
    }
}

/// Unix `0600` UDS JSONL collector enforcing `0700` parent dirs and `peer_cred()` UID verification.
#[cfg(unix)]
pub struct UdsCollectorReceiver {
    config: UdsCollectorConfig,
    pipeline: Arc<CollectorPipeline>,
    task: TaskHandleSlot,
}

#[cfg(unix)]
impl UdsCollectorReceiver {
    /// Creates a new disconnected `UdsCollectorReceiver`.
    pub fn new(config: UdsCollectorConfig) -> Self {
        let instance = config.source_instance.clone();
        Self {
            config,
            pipeline: Arc::new(CollectorPipeline::new(instance)),
            task: TaskHandleSlot::new(),
        }
    }

    /// Attaches an `ArtifactVault` to persist raw UDS JSONL payloads (`raw_ref`).
    pub fn with_vault(mut self, vault: Arc<dyn ArtifactVault>) -> Self {
        pipeline_mut(&mut self.pipeline).vault = Some(vault);
        self
    }

    /// Attaches an `EventBus` to publish normalized events.
    pub fn with_bus(mut self, bus: Arc<dyn EventBus>) -> Self {
        pipeline_mut(&mut self.pipeline).bus = Some(bus);
        self
    }

    /// Attaches a `SourceRateLimiter` enforcing `ING-03` priority shedding.
    pub fn with_rate_limiter(mut self, limiter: Arc<SourceRateLimiter>) -> Self {
        pipeline_mut(&mut self.pipeline).rate_limiter = Some(limiter);
        self
    }

    /// Attaches a `HybridEgressGate` for `HybridEdgeCloud` PII scrubbing.
    pub fn with_hybrid_egress_gate(mut self, gate: Arc<HybridEgressGate>) -> Self {
        pipeline_mut(&mut self.pipeline).hybrid_gate = Some(gate);
        self
    }

    /// Returns admission/rejection statistics.
    pub fn stats(&self) -> CollectorStats {
        self.pipeline.stats()
    }

    /// Pre-creates `0700` parent directory, binds `0600` UDS socket, and enforces `peer_cred()` UIDs.
    pub async fn start(&self) -> Result<PathBuf, IngestError> {
        self.config.validate()?;
        prepare_private_uds_parent(&self.config.socket_path)?;
        ensure_safe_uds_bind_path(&self.config.socket_path)?;

        let listener = tokio::net::UnixListener::bind(&self.config.socket_path)?;
        fs::set_permissions(&self.config.socket_path, fs::Permissions::from_mode(0o600))?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let pipeline = Arc::clone(&self.pipeline);
        let allowed_uids = self.config.allowed_uids.clone();
        let mapper = self.config.profile.clone().map(DeclarativeMapper::new);
        let source_instance = self.config.source_instance.clone();
        let tenant_scope = self.config.tenant_scope.clone();
        let max_line_bytes = self.config.max_line_bytes;

        pipeline.set_healthy(true);
        let handle = tokio::spawn(async move {
            loop {
                let (stream, _) = tokio::select! {
                    biased;
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    accepted = listener.accept() => match accepted {
                        Ok(pair) => pair,
                        Err(_) => continue,
                    }
                };
                let peer_uid = match stream.peer_cred() {
                    Ok(cred) => cred.uid(),
                    Err(e) => {
                        tracing::warn!("failed UDS peer_cred check: {e}");
                        pipeline.inc_uid_err();
                        continue;
                    }
                };
                if !allowed_uids.contains(&peer_uid) {
                    tracing::warn!(peer_uid, "rejected unauthorized UDS peer UID");
                    pipeline.inc_uid_err();
                    continue;
                }
                let pipe = pipeline.clone();
                let map = mapper.clone();
                let inst = source_instance.clone();
                let tenant = tenant_scope.clone();
                tokio::spawn(async move {
                    serve_jsonl_stream(
                        stream,
                        pipe,
                        map,
                        inst,
                        tenant,
                        SourceKind::Custom,
                        max_line_bytes,
                    )
                    .await;
                });
            }
            pipeline.set_healthy(false);
        });

        self.task.store(shutdown_tx, handle).await?;
        Ok(self.config.socket_path.clone())
    }

    /// Gracefully stops the UDS receiver and removes the bound socket file.
    pub async fn stop(&self) {
        self.task.stop(&self.pipeline).await;
        cleanup_uds_socket(&self.config.socket_path);
    }
}

#[cfg(unix)]
impl Drop for UdsCollectorReceiver {
    fn drop(&mut self) {
        self.task.signal_drop();
        cleanup_uds_socket(&self.config.socket_path);
    }
}

#[cfg(unix)]
impl TelemetrySource for UdsCollectorReceiver {
    fn source_kind(&self) -> SourceKind {
        self.config
            .profile
            .as_ref()
            .map_or(SourceKind::Custom, |p| p.source_kind.clone())
    }

    fn source_instance(&self) -> &str {
        &self.config.source_instance
    }

    fn poll_batch(
        &self,
        max_events: usize,
    ) -> BoxFuture<'_, Result<Vec<EventEnvelope>, CoreError>> {
        Box::pin(async move {
            self.pipeline
                .poll_batch(max_events, "UDS collector receiver is not running")
                .await
        })
    }

    fn health_status(&self) -> BoxFuture<'_, Result<bool, CoreError>> {
        Box::pin(async move { Ok(self.pipeline.is_healthy()) })
    }
}

#[cfg(unix)]
fn prepare_private_uds_parent(socket_path: &Path) -> Result<(), IngestError> {
    let Some(parent) = socket_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(());
    };
    fs::create_dir_all(parent)?;
    let meta = fs::symlink_metadata(parent)?;
    if meta.file_type().is_symlink() {
        return Err(IngestError::Core(CoreError::PolicyViolation {
            rule: "no-symlink-target".to_owned(),
            reason: format!("refusing symlink UDS parent dir `{}`", parent.display()),
        }));
    }
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(unix)]
fn ensure_safe_uds_bind_path(socket_path: &Path) -> Result<(), IngestError> {
    match fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(IngestError::Core(CoreError::PolicyViolation {
                    rule: "no-symlink-target".to_owned(),
                    reason: format!("refusing symlink UDS path `{}`", socket_path.display()),
                }));
            }
            if meta.file_type().is_socket() {
                fs::remove_file(socket_path)?;
                Ok(())
            } else {
                Err(IngestError::Validation {
                    field: "socket_path".to_owned(),
                    reason: format!(
                        "refusing to overwrite non-socket path `{}`",
                        socket_path.display()
                    ),
                })
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(unix)]
fn cleanup_uds_socket(socket_path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(socket_path)
        && meta.file_type().is_socket()
    {
        let _ = fs::remove_file(socket_path);
    }
}

/// Configuration for [`MtlsTcpByoReceiver`].
#[derive(Debug, Clone)]
pub struct MtlsTcpByoConfig {
    pub bind_addr: SocketAddr,
    pub source_instance: String,
    pub tenant_scope: String,
    pub server_cert_pem: Vec<u8>,
    pub server_key_pem: Vec<u8>,
    pub client_ca_pem: Vec<u8>,
    pub profile: Option<ConnectorProfile>,
    pub max_line_bytes: usize,
}

impl MtlsTcpByoConfig {
    /// Validates BYO mTLS TCP receiver config and mandatory certificates.
    pub fn validate(&self) -> Result<(), IngestError> {
        require_non_blank_field("source_instance", &self.source_instance)?;
        require_non_blank_field("tenant_scope", &self.tenant_scope)?;
        if self.max_line_bytes == 0 {
            return Err(IngestError::Validation {
                field: "max_line_bytes".to_owned(),
                reason: "must be positive".to_owned(),
            });
        }
        if let Some(p) = &self.profile {
            p.validate()?;
        }
        validate_mtls_materials(
            &self.server_cert_pem,
            &self.server_key_pem,
            &self.client_ca_pem,
        )
    }
}

/// Cross-platform `tokio-rustls` mandatory-mTLS JSONL TCP `TelemetrySource` for arbitrary BYO collectors.
pub struct MtlsTcpByoReceiver {
    config: MtlsTcpByoConfig,
    pipeline: Arc<CollectorPipeline>,
    bound_addr: Mutex<Option<SocketAddr>>,
    task: TaskHandleSlot,
}

impl MtlsTcpByoReceiver {
    /// Creates a new disconnected `MtlsTcpByoReceiver`.
    pub fn new(config: MtlsTcpByoConfig) -> Self {
        let instance = config.source_instance.clone();
        Self {
            config,
            pipeline: Arc::new(CollectorPipeline::new(instance)),
            bound_addr: Mutex::new(None),
            task: TaskHandleSlot::new(),
        }
    }

    /// Attaches an `ArtifactVault` to persist raw JSONL payloads (`raw_ref`).
    pub fn with_vault(mut self, vault: Arc<dyn ArtifactVault>) -> Self {
        pipeline_mut(&mut self.pipeline).vault = Some(vault);
        self
    }

    /// Attaches an `EventBus` to publish normalized events and `TelemetryShed`.
    pub fn with_bus(mut self, bus: Arc<dyn EventBus>) -> Self {
        pipeline_mut(&mut self.pipeline).bus = Some(bus);
        self
    }

    /// Attaches a `SourceRateLimiter` enforcing `ING-03` priority shedding.
    pub fn with_rate_limiter(mut self, limiter: Arc<SourceRateLimiter>) -> Self {
        pipeline_mut(&mut self.pipeline).rate_limiter = Some(limiter);
        self
    }

    /// Attaches a `HybridEgressGate` for `HybridEdgeCloud` PII scrubbing.
    pub fn with_hybrid_egress_gate(mut self, gate: Arc<HybridEgressGate>) -> Self {
        pipeline_mut(&mut self.pipeline).hybrid_gate = Some(gate);
        self
    }

    /// Returns admission/rejection statistics.
    pub fn stats(&self) -> CollectorStats {
        self.pipeline.stats()
    }

    /// Returns the bound mTLS TCP socket address when running.
    pub async fn local_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.lock().await
    }

    /// Starts the cross-platform mandatory-mTLS BYO JSONL TCP server.
    pub async fn start(&self) -> Result<SocketAddr, IngestError> {
        self.config.validate()?;
        let acceptor = prepare_mtls_listener(
            &self.config.server_cert_pem,
            &self.config.server_key_pem,
            &self.config.client_ca_pem,
        )?;
        let listener = TcpListener::bind(self.config.bind_addr).await?;
        let local_addr = listener.local_addr()?;
        *self.bound_addr.lock().await = Some(local_addr);

        let pipeline = Arc::clone(&self.pipeline);
        let mapper = self.config.profile.clone().map(DeclarativeMapper::new);
        let source_instance = self.config.source_instance.clone();
        let tenant_scope = self.config.tenant_scope.clone();
        let max_line_bytes = self.config.max_line_bytes;

        let (shutdown_tx, handle) = spawn_mtls_tcp_server(
            listener,
            acceptor,
            pipeline.clone(),
            move |tls_stream, pipe| {
                let mapper = mapper.clone();
                let source_instance = source_instance.clone();
                let tenant_scope = tenant_scope.clone();
                async move {
                    serve_jsonl_stream(
                        tls_stream,
                        pipe,
                        mapper,
                        source_instance,
                        tenant_scope,
                        SourceKind::Custom,
                        max_line_bytes,
                    )
                    .await;
                }
            },
        );
        pipeline.set_healthy(true);
        self.task.store(shutdown_tx, handle).await?;
        Ok(local_addr)
    }

    /// Gracefully stops the mTLS BYO TCP server.
    pub async fn stop(&self) {
        self.task.stop(&self.pipeline).await;
        *self.bound_addr.lock().await = None;
    }
}

impl Drop for MtlsTcpByoReceiver {
    fn drop(&mut self) {
        self.task.signal_drop();
    }
}

impl TelemetrySource for MtlsTcpByoReceiver {
    fn source_kind(&self) -> SourceKind {
        self.config
            .profile
            .as_ref()
            .map_or(SourceKind::Custom, |p| p.source_kind.clone())
    }

    fn source_instance(&self) -> &str {
        &self.config.source_instance
    }

    fn poll_batch(
        &self,
        max_events: usize,
    ) -> BoxFuture<'_, Result<Vec<EventEnvelope>, CoreError>> {
        Box::pin(async move {
            self.pipeline
                .poll_batch(max_events, "mTLS TCP BYO receiver is not running")
                .await
        })
    }

    fn health_status(&self) -> BoxFuture<'_, Result<bool, CoreError>> {
        Box::pin(async move { Ok(self.pipeline.is_healthy()) })
    }
}

fn validate_mtls_materials(
    server_cert_pem: &[u8],
    server_key_pem: &[u8],
    client_ca_pem: &[u8],
) -> Result<(), IngestError> {
    if server_cert_pem.is_empty() || server_key_pem.is_empty() || client_ca_pem.is_empty() {
        return Err(IngestError::Tls(
            "mTLS server cert, key, and client CA PEM must all be non-empty".to_owned(),
        ));
    }
    Ok(())
}

fn spawn_mtls_tcp_server<F, Fut>(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    pipeline: Arc<CollectorPipeline>,
    handler: F,
) -> (watch::Sender<bool>, JoinHandle<()>)
where
    F: Fn(TlsStream<TcpStream>, Arc<CollectorPipeline>) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let handle = tokio::spawn(async move {
        loop {
            let (tcp, peer_addr) = tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                accepted = listener.accept() => match accepted {
                    Ok(pair) => pair,
                    Err(_) => continue,
                }
            };
            let acc = acceptor.clone();
            let pipe = pipeline.clone();
            let handler_fn = handler.clone();
            tokio::spawn(async move {
                match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acc.accept(tcp)).await {
                    Ok(Ok(tls_stream)) => {
                        handler_fn(tls_stream, pipe).await;
                    }
                    Ok(Err(err)) => {
                        tracing::warn!(%peer_addr, "rejected mTLS client connection: {err}");
                        pipe.inc_tls_err();
                    }
                    Err(_) => {
                        tracing::warn!(%peer_addr, "mTLS client handshake timed out");
                        pipe.inc_tls_err();
                    }
                }
            });
        }
        pipeline.set_healthy(false);
    });
    (shutdown_tx, handle)
}

async fn serve_jsonl_stream<S: tokio::io::AsyncRead + Unpin>(
    stream: S,
    pipeline: Arc<CollectorPipeline>,
    mapper: Option<DeclarativeMapper>,
    source_instance: String,
    tenant_scope: String,
    fallback_kind: SourceKind,
    max_line_bytes: usize,
) {
    let mut reader = BufReader::new(stream);
    loop {
        match read_bounded_line(&mut reader, max_line_bytes).await {
            Ok(Some(mut raw_line)) => {
                if raw_line.ends_with(b"\r") {
                    raw_line.pop();
                }
                if raw_line.iter().all(|b| b.is_ascii_whitespace()) {
                    continue;
                }
                let Ok(line_str) = std::str::from_utf8(&raw_line) else {
                    pipeline.inc_parse_err();
                    continue;
                };
                let ingest_ts = Utc::now();
                let parsed = match &mapper {
                    Some(m) => m.normalize_json_line(line_str, ingest_ts),
                    None => serde_json::from_str::<Value>(line_str)
                        .map_err(|e| IngestError::Connector(format!("invalid JSON line: {e}")))
                        .and_then(|val| {
                            normalize_ocsf_or_ecs_value(
                                &val,
                                &source_instance,
                                &tenant_scope,
                                Some(fallback_kind.clone()),
                                ingest_ts,
                            )
                        }),
                };
                match parsed {
                    Ok(env) => {
                        let _ = pipeline.ingest_envelope(env, &raw_line).await;
                    }
                    Err(_) => {
                        pipeline.inc_parse_err();
                    }
                }
            }
            Ok(None) => break,
            Err(IngestError::FrameTooLarge { .. }) => {
                pipeline.inc_oversized();
                // Drain until end of oversized line so subsequent valid lines can proceed.
                if drain_until_newline(&mut reader).await.is_err() {
                    break;
                }
            }
            Err(_) => {
                pipeline.inc_parse_err();
                break;
            }
        }
    }
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_line_bytes: usize,
) -> Result<Option<Vec<u8>>, IngestError> {
    let mut line = Vec::new();
    loop {
        let slice = reader.fill_buf().await?;
        if slice.is_empty() {
            return Ok((!line.is_empty()).then_some(line));
        }
        if let Some(nl_idx) = slice.iter().position(|&b| b == b'\n') {
            let new_len = line.len().saturating_add(nl_idx);
            check_line_bytes(new_len, max_line_bytes)?;
            line.extend_from_slice(&slice[..nl_idx]);
            reader.consume(nl_idx + 1);
            return Ok(Some(line));
        }
        let new_len = line.len().saturating_add(slice.len());
        if new_len > max_line_bytes {
            let take = max_line_bytes.saturating_sub(line.len());
            reader.consume(take);
            return Err(IngestError::FrameTooLarge {
                len: new_len,
                max: max_line_bytes,
            });
        }
        line.extend_from_slice(slice);
        let consumed = slice.len();
        reader.consume(consumed);
    }
}

async fn drain_until_newline<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<(), std::io::Error> {
    loop {
        let slice = reader.fill_buf().await?;
        if slice.is_empty() {
            return Ok(());
        }
        if let Some(nl_idx) = slice.iter().position(|&b| b == b'\n') {
            reader.consume(nl_idx + 1);
            return Ok(());
        }
        let len = slice.len();
        reader.consume(len);
    }
}
