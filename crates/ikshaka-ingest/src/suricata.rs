use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use chrono::{DateTime, NaiveDateTime, Utc};
use ikshaka_core::{
    ActuatorKind, ApprovalScope, ApprovalTicket, ArtifactVault, BoxFuture, ContainmentActuator,
    ContainmentIntent, ContainmentOutcome, ContainmentReceipt, CoreError, EntityKind, EntityRef,
    EventEnvelope, KillSwitch, NetworkTuple, RedactionState, Severity, SourceKind, TelemetrySource,
};
use ikshaka_policy::{
    AtomicKillSwitch, PolicyApprovalGate, ProtectedAssets, validate_human_operator_id,
};
use ikshaka_storage::CursorDedupStore;
use notify::{Event as NotifyEvent, RecursiveMode, Watcher};
use serde_json::{Map, Value};
use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::error::IngestError;
use crate::normalize::{
    EntityExtractionInput, NormalizationInput, normalize_event, parse_severity,
    severity_to_bus_priority,
};
use crate::rate_limit::{RateDecision, SourceRateLimiter, check_line_bytes};

// shortcut: fixed in-memory poll queue cap of 8192 events, upgrade to configurable bus sink when wiring ikshakad
const MAX_BUFFERED_EVENTS: usize = 8_192;
const EVE_READ_CHUNK_BYTES: usize = 64 * 1024;
const DEFAULT_ACTUATOR_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_HOSTBIT_NAME: &str = "ikshaka_block";
const DEFAULT_HOSTBIT_EXPIRE_SECS: u64 = 900;
const AUTONOMOUS_POLICY_OPERATOR_ID: &str = "policy:autonomous";

/// Transport mode for external Suricata EVE JSON ingestion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuricataTransport {
    UnixStream(PathBuf),
    EveFile(PathBuf),
    RedisStream {
        url: String,
        stream_key: String,
        group: String,
        consumer: String,
    },
}

/// Configuration for the wire/process-isolated Suricata EVE ingestion adapter.
#[derive(Debug, Clone)]
pub struct SuricataConfig {
    pub transport: SuricataTransport,
    pub source_instance: String,
    pub tenant_scope: String,
    pub max_line_bytes: usize,
    pub poll_interval: Duration,
}

impl Default for SuricataConfig {
    fn default() -> Self {
        Self {
            transport: SuricataTransport::EveFile(PathBuf::from("/var/log/suricata/eve.json")),
            source_instance: "suricata-01".to_owned(),
            tenant_scope: "default".to_owned(),
            max_line_bytes: 256 * 1024,
            poll_interval: Duration::from_millis(250),
        }
    }
}

impl SuricataConfig {
    /// Validates transport parameters, Redis connection URL, and watcher config.
    pub fn validate(&self) -> Result<(), IngestError> {
        if self.source_instance.trim().is_empty() {
            return Err(IngestError::Validation {
                field: "source_instance".to_owned(),
                reason: "must not be empty".to_owned(),
            });
        }
        if self.tenant_scope.trim().is_empty() {
            return Err(IngestError::Validation {
                field: "tenant_scope".to_owned(),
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
        match &self.transport {
            SuricataTransport::EveFile(path) => {
                if path.as_os_str().is_empty() {
                    return Err(IngestError::Validation {
                        field: "eve_file".to_owned(),
                        reason: "path must not be empty".to_owned(),
                    });
                }
            }
            SuricataTransport::UnixStream(path) => {
                #[cfg(not(unix))]
                {
                    let _ = path;
                    return Err(IngestError::Validation {
                        field: "unix_stream".to_owned(),
                        reason:
                            "Suricata unix_stream transport is unsupported on non-Unix platforms"
                                .to_owned(),
                    });
                }
                #[cfg(unix)]
                if path.as_os_str().is_empty() {
                    return Err(IngestError::Validation {
                        field: "unix_stream".to_owned(),
                        reason: "socket path must not be empty".to_owned(),
                    });
                }
            }
            SuricataTransport::RedisStream {
                url,
                stream_key,
                group,
                consumer,
            } => {
                if stream_key.trim().is_empty()
                    || group.trim().is_empty()
                    || consumer.trim().is_empty()
                {
                    return Err(IngestError::Validation {
                        field: "redis_stream".to_owned(),
                        reason: "stream_key, group, and consumer must not be empty".to_owned(),
                    });
                }
                redis::Client::open(url.as_str()).map_err(|e| IngestError::Validation {
                    field: "redis.url".to_owned(),
                    reason: e.to_string(),
                })?;
            }
        }
        let _notify_cfg = notify::Config::default().with_poll_interval(self.poll_interval);
        Ok(())
    }
}

/// Parses one Suricata EVE JSON line (`alert`, `dns`, `http`, `tls`, `flow`, `anomaly`) into `EventEnvelope` v1.
pub fn parse_eve_line(
    line: &str,
    config: &SuricataConfig,
    ingest_ts: DateTime<Utc>,
) -> Result<EventEnvelope, IngestError> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    check_line_bytes(trimmed.len(), config.max_line_bytes)?;
    let input = build_eve_normalization_input(trimmed, config, ingest_ts, false)?
        .ok_or_else(|| IngestError::Connector("unsupported Suricata event_type".to_owned()))?;
    normalize_event(input)
}

/// Enforces line caps, optionally stores the raw EVE JSON line in `ArtifactVault`, and seals `EventEnvelope` v1.
pub async fn ingest_eve_line(
    line: &str,
    config: &SuricataConfig,
    ingest_ts: DateTime<Utc>,
    vault: Option<&dyn ArtifactVault>,
) -> Result<EventEnvelope, IngestError> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    check_line_bytes(trimmed.len(), config.max_line_bytes)?;
    let mut input = build_eve_normalization_input(trimmed, config, ingest_ts, false)?
        .ok_or_else(|| IngestError::Connector("unsupported Suricata event_type".to_owned()))?;
    if let Some(vault_ref) = vault {
        let priority = severity_to_bus_priority(input.severity);
        let artifact_id = vault_ref.store(trimmed.as_bytes(), priority).await?;
        input.raw_ref = Some(artifact_id);
    }
    normalize_event(input)
}

fn build_eve_normalization_input(
    line: &str,
    config: &SuricataConfig,
    ingest_ts: DateTime<Utc>,
    skip_housekeeping: bool,
) -> Result<Option<NormalizationInput>, IngestError> {
    if line.trim().is_empty() {
        return Err(IngestError::Connector("empty Suricata EVE line".to_owned()));
    }
    let root: Value = serde_json::from_str(line)
        .map_err(|e| IngestError::Connector(format!("invalid Suricata EVE JSON: {e}")))?;
    let obj = root.as_object().ok_or_else(|| {
        IngestError::Connector("Suricata EVE record must be JSON object".to_owned())
    })?;

    let event_type = obj
        .get("event_type")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| IngestError::Connector("missing Suricata `event_type`".to_owned()))?;

    let is_supported = matches!(
        event_type,
        "alert" | "dns" | "http" | "tls" | "flow" | "anomaly"
    );
    if !is_supported {
        if skip_housekeeping
            && matches!(
                event_type,
                "stats" | "fileinfo" | "dhcp" | "smb" | "ssh" | "quic"
            )
        {
            return Ok(None);
        }
        return Err(IngestError::Connector(format!(
            "unsupported Suricata event_type `{event_type}`"
        )));
    }

    let ts_raw = obj
        .get("timestamp")
        .and_then(Value::as_str)
        .ok_or_else(|| IngestError::Connector("missing Suricata `timestamp`".to_owned()))?;
    let source_ts = parse_suricata_timestamp(ts_raw)?;

    let (network_tuple, mut extra_entities) = extract_network_and_ips(obj);
    let mut domains = Vec::new();
    let mut mitre_tactics = Vec::new();

    extract_dns_indicators(obj, &mut domains, &mut extra_entities);
    extract_http_indicators(obj, &mut domains, &mut extra_entities);
    extract_tls_indicators(obj, &mut domains, &mut extra_entities);

    let (severity, confidence) = match event_type {
        "alert" => extract_alert_fields(obj, &mut extra_entities, &mut mitre_tactics),
        "anomaly" => {
            let sev = obj
                .get("anomaly")
                .and_then(Value::as_object)
                .and_then(|a| a.get("severity"))
                .and_then(parse_severity_value)
                .unwrap_or(Severity::Medium);
            (sev, 0.75)
        }
        "dns" | "http" | "tls" => (Severity::Info, 0.85),
        "flow" => {
            let alerted = obj
                .get("flow")
                .and_then(Value::as_object)
                .and_then(|f| f.get("alerted"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            (
                if alerted {
                    Severity::Low
                } else {
                    Severity::Info
                },
                0.90,
            )
        }
        _ => (Severity::Info, 0.80),
    };

    let host_id = obj
        .get("host")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    Ok(Some(NormalizationInput {
        ingest_ts,
        source_ts,
        source_kind: SourceKind::Suricata,
        source_instance: config.source_instance.clone(),
        host_id,
        tenant_scope: config.tenant_scope.clone(),
        severity,
        confidence,
        network_tuple,
        process_ctx: None,
        mitre_tactics,
        extraction: EntityExtractionInput {
            domains,
            extra_entities,
            ..EntityExtractionInput::default()
        },
        raw_ref: None,
        trace_id: None,
        span_id: None,
        redaction_state: RedactionState::RawLocal,
    }))
}

fn parse_suricata_timestamp(raw: &str) -> Result<DateTime<Utc>, IngestError> {
    let trimmed = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Ok(dt.with_timezone(&Utc));
    }
    if let Ok(dt) = DateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S%.f%z") {
        return Ok(dt.with_timezone(&Utc));
    }
    if let Ok(dt) = DateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S%z") {
        return Ok(dt.with_timezone(&Utc));
    }
    if let Ok(ndt) = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S%.f") {
        return Ok(ndt.and_utc());
    }
    Err(IngestError::Connector(format!(
        "invalid Suricata EVE timestamp `{trimmed}`"
    )))
}

fn parse_severity_value(val: &Value) -> Option<Severity> {
    match val {
        Value::Number(n) => parse_severity(&n.to_string()),
        Value::String(s) => parse_severity(s),
        _ => None,
    }
}

fn extract_u16_value(val: Option<&Value>) -> u16 {
    match val {
        Some(Value::Number(n)) => n.as_u64().and_then(|v| u16::try_from(v).ok()).unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<u16>().unwrap_or(0),
        _ => 0,
    }
}

fn extract_u64_value(val: Option<&Value>) -> Option<u64> {
    match val {
        Some(Value::Number(n)) => n.as_u64(),
        Some(Value::String(s)) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn extract_network_and_ips(obj: &Map<String, Value>) -> (Option<NetworkTuple>, Vec<EntityRef>) {
    let src_ip = obj
        .get("src_ip")
        .and_then(Value::as_str)
        .and_then(|s| s.trim().parse::<IpAddr>().ok());
    let dst_ip = obj
        .get("dest_ip")
        .and_then(Value::as_str)
        .and_then(|s| s.trim().parse::<IpAddr>().ok());

    let flow_id = match obj.get("flow_id") {
        Some(Value::Number(n)) => Some(n.to_string()),
        Some(Value::String(s)) => {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_owned())
        }
        _ => None,
    };

    if let (Some(src), Some(dst)) = (src_ip, dst_ip) {
        let proto = obj
            .get("proto")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_owned());
        return (
            Some(NetworkTuple {
                src_ip: src,
                src_port: extract_u16_value(obj.get("src_port")),
                dst_ip: dst,
                dst_port: extract_u16_value(obj.get("dest_port")),
                proto,
                flow_id,
            }),
            Vec::new(),
        );
    }

    let mut extra = Vec::new();
    for ip in [src_ip, dst_ip].into_iter().flatten() {
        if !ip.is_unspecified() {
            let s = ip.to_string();
            extra.push(EntityRef {
                kind: EntityKind::Ip,
                id: s.clone(),
                label: s,
                attributes: BTreeMap::new(),
            });
        }
    }
    (None, extra)
}

fn extract_alert_fields(
    obj: &Map<String, Value>,
    extra_entities: &mut Vec<EntityRef>,
    mitre_tactics: &mut Vec<String>,
) -> (Severity, f64) {
    let Some(alert) = obj.get("alert").and_then(Value::as_object) else {
        return (Severity::High, 0.85);
    };

    let severity = alert
        .get("severity")
        .and_then(parse_severity_value)
        .unwrap_or(Severity::High);
    let confidence = alert
        .get("confidence")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite() && (0.0..=1.0).contains(v))
        .unwrap_or(0.85);

    let sid = extract_u64_value(alert.get("signature_id"));
    let gid = extract_u64_value(alert.get("gid"));
    let rev = extract_u64_value(alert.get("rev"));
    let signature = alert
        .get("signature")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let category = alert
        .get("category")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut attrs = BTreeMap::new();
    if let Some(s) = sid {
        attrs.insert("sid".to_owned(), s.to_string());
    }
    if let Some(g) = gid {
        attrs.insert("gid".to_owned(), g.to_string());
    }
    if let Some(r) = rev {
        attrs.insert("rev".to_owned(), r.to_string());
    }
    if let Some(sig) = signature {
        attrs.insert("signature".to_owned(), sig.to_owned());
    }
    if let Some(cat) = category {
        attrs.insert("category".to_owned(), cat.to_owned());
    }

    if let Some(sid_val) = sid {
        let gid_val = gid.unwrap_or(1);
        attrs
            .entry("gid".to_owned())
            .or_insert_with(|| gid_val.to_string());
        let id = match rev {
            Some(r) => format!("{gid_val}:{sid_val}:{r}"),
            None => format!("{gid_val}:{sid_val}"),
        };
        let label = signature.unwrap_or(id.as_str()).to_owned();
        extra_entities.push(EntityRef {
            kind: EntityKind::Rule,
            id,
            label,
            attributes: attrs,
        });
    } else if let Some(sig) = signature {
        extra_entities.push(EntityRef {
            kind: EntityKind::Rule,
            id: sig.to_owned(),
            label: sig.to_owned(),
            attributes: attrs,
        });
    }

    if let Some(metadata) = alert.get("metadata").and_then(Value::as_object) {
        for (k, v) in metadata {
            let kl = k.to_ascii_lowercase();
            if kl.contains("mitre")
                || kl.contains("tactic")
                || kl.contains("technique")
                || kl.contains("attack")
            {
                collect_mitre_strings(v, mitre_tactics);
            }
        }
    }
    if let Some(top_mitre) = alert
        .get("mitre_tactics")
        .or_else(|| obj.get("mitre_tactics"))
    {
        collect_mitre_strings(top_mitre, mitre_tactics);
    }

    (severity, confidence)
}

fn collect_mitre_strings(val: &Value, out: &mut Vec<String>) {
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
                collect_mitre_strings(item, out);
            }
        }
        Value::Object(map) => {
            for item in map.values() {
                collect_mitre_strings(item, out);
            }
        }
        _ => {}
    }
}

fn push_host_or_ip(raw: &str, domains: &mut Vec<String>, extra_entities: &mut Vec<EntityRef>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    let host = strip_port_from_host(trimmed);
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !ip.is_unspecified() {
            let ip_s = ip.to_string();
            extra_entities.push(EntityRef {
                kind: EntityKind::Ip,
                id: ip_s.clone(),
                label: ip_s,
                attributes: BTreeMap::new(),
            });
        }
    } else if !host.is_empty() {
        domains.push(host.to_owned());
    }
}

fn strip_port_from_host(raw: &str) -> &str {
    if let Some(rest) = raw.strip_prefix('[')
        && let Some((v6, _)) = rest.split_once(']')
    {
        return v6;
    }
    if let Some((host, port)) = raw.rsplit_once(':')
        && !host.contains(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        return host;
    }
    raw
}

fn extract_dns_indicators(
    obj: &Map<String, Value>,
    domains: &mut Vec<String>,
    extra_entities: &mut Vec<EntityRef>,
) {
    let Some(dns) = obj.get("dns").and_then(Value::as_object) else {
        return;
    };
    if let Some(rrname) = dns.get("rrname").and_then(Value::as_str) {
        push_host_or_ip(rrname, domains, extra_entities);
    }
    for key in ["queries", "answers"] {
        if let Some(arr) = dns.get(key).and_then(Value::as_array) {
            for item in arr {
                if let Some(map) = item.as_object() {
                    if let Some(name) = map.get("rrname").and_then(Value::as_str) {
                        push_host_or_ip(name, domains, extra_entities);
                    }
                    if let Some(rdata) = map.get("rdata").and_then(Value::as_str) {
                        let rrtype = map.get("rrtype").and_then(Value::as_str).unwrap_or("");
                        if matches!(rrtype, "A" | "AAAA" | "CNAME" | "NS" | "PTR" | "") {
                            push_host_or_ip(rdata, domains, extra_entities);
                        }
                    }
                }
            }
        }
    }
    if let Some(grouped) = dns.get("grouped").and_then(Value::as_object) {
        for (rrtype, vals) in grouped {
            if matches!(rrtype.as_str(), "A" | "AAAA" | "CNAME" | "NS" | "PTR")
                && let Some(arr) = vals.as_array()
            {
                for v in arr {
                    if let Some(s) = v.as_str() {
                        push_host_or_ip(s, domains, extra_entities);
                    }
                }
            }
        }
    }
}

fn extract_http_indicators(
    obj: &Map<String, Value>,
    domains: &mut Vec<String>,
    extra_entities: &mut Vec<EntityRef>,
) {
    if let Some(host) = obj
        .get("http")
        .and_then(Value::as_object)
        .and_then(|h| h.get("hostname"))
        .and_then(Value::as_str)
    {
        push_host_or_ip(host, domains, extra_entities);
    }
}

fn extract_tls_indicators(
    obj: &Map<String, Value>,
    domains: &mut Vec<String>,
    extra_entities: &mut Vec<EntityRef>,
) {
    if let Some(sni) = obj
        .get("tls")
        .and_then(Value::as_object)
        .and_then(|t| t.get("sni"))
        .and_then(Value::as_str)
    {
        push_host_or_ip(sni, domains, extra_entities);
    }
}

struct RunningWorker {
    shutdown_tx: watch::Sender<bool>,
    handle: JoinHandle<()>,
    #[cfg(unix)]
    owned_uds_path: Option<PathBuf>,
}

/// Process-isolated `TelemetrySource` adapter consuming Suricata EVE JSON events.
pub struct SuricataSource {
    config: SuricataConfig,
    buffer: Arc<Mutex<VecDeque<EventEnvelope>>>,
    healthy: Arc<AtomicBool>,
    rejected_lines: Arc<AtomicU64>,
    vault: Option<Arc<dyn ArtifactVault>>,
    cursor_store: Option<Arc<CursorDedupStore>>,
    rate_limiter: Option<Arc<SourceRateLimiter>>,
    worker: Mutex<Option<RunningWorker>>,
}

impl SuricataSource {
    /// Creates a new disconnected `SuricataSource`.
    pub fn new(config: SuricataConfig) -> Self {
        Self {
            config,
            buffer: Arc::new(Mutex::new(VecDeque::new())),
            healthy: Arc::new(AtomicBool::new(false)),
            rejected_lines: Arc::new(AtomicU64::new(0)),
            vault: None,
            cursor_store: None,
            rate_limiter: None,
            worker: Mutex::new(None),
        }
    }

    /// Attaches an `ArtifactVault` (`FsArtifactVault`) for `raw_ref` raw EVE JSON persistence.
    pub fn with_vault(mut self, vault: Arc<dyn ArtifactVault>) -> Self {
        self.vault = Some(vault);
        self
    }

    /// Attaches a durable `CursorDedupStore` for `EveFile` byte-offset persistence across restarts.
    pub fn with_cursor_store(mut self, store: Arc<CursorDedupStore>) -> Self {
        self.cursor_store = Some(store);
        self
    }

    /// Attaches a per-source `SourceRateLimiter` protecting `P0` alerts under flood conditions.
    pub fn with_rate_limiter(mut self, limiter: Arc<SourceRateLimiter>) -> Self {
        self.rate_limiter = Some(limiter);
        self
    }

    /// Returns the adapter configuration.
    pub fn config(&self) -> &SuricataConfig {
        &self.config
    }

    /// Returns the attached `CursorDedupStore`, if configured.
    pub fn cursor_store(&self) -> Option<&Arc<CursorDedupStore>> {
        self.cursor_store.as_ref()
    }

    /// Returns total lines rejected for exceeding `max_line_bytes`, malformed JSON, or throttling.
    pub fn rejected_line_count(&self) -> u64 {
        self.rejected_lines.load(Ordering::Acquire)
    }

    /// Validates configuration, initializes transport connections/watchers, and starts ingestion.
    pub async fn start(&self) -> Result<(), IngestError> {
        self.config.validate()?;
        let mut worker_guard = self.worker.lock().await;
        if worker_guard.is_some() {
            return Err(IngestError::Core(CoreError::Conflict {
                reason: "SuricataSource is already running".to_owned(),
            }));
        }

        let pipeline = PipelineContext {
            config: self.config.clone(),
            buffer: Arc::clone(&self.buffer),
            healthy: Arc::clone(&self.healthy),
            rejected_lines: Arc::clone(&self.rejected_lines),
            vault: self.vault.clone(),
            cursor_store: self.cursor_store.clone(),
            rate_limiter: self.rate_limiter.clone(),
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let running = match &self.config.transport {
            SuricataTransport::EveFile(path) => {
                start_eve_file_worker(path, pipeline, shutdown_tx, shutdown_rx).await?
            }
            SuricataTransport::UnixStream(path) => {
                start_unix_stream_worker(path, pipeline, shutdown_tx, shutdown_rx).await?
            }
            SuricataTransport::RedisStream {
                url,
                stream_key,
                group,
                consumer,
            } => {
                start_redis_stream_worker(
                    url,
                    stream_key,
                    group,
                    consumer,
                    pipeline,
                    shutdown_tx,
                    shutdown_rx,
                )
                .await?
            }
        };

        self.healthy.store(true, Ordering::Release);
        *worker_guard = Some(running);
        Ok(())
    }

    /// Gracefully stops the background ingestion worker and releases transport handles.
    pub async fn stop(&self) {
        self.healthy.store(false, Ordering::Release);
        let running = self.worker.lock().await.take();
        if let Some(w) = running {
            let _ = w.shutdown_tx.send(true);
            let _ = w.handle.await;
            #[cfg(unix)]
            if let Some(uds_path) = w.owned_uds_path {
                let _ = fs::remove_file(uds_path);
            }
        }
    }
}

impl Drop for SuricataSource {
    fn drop(&mut self) {
        self.healthy.store(false, Ordering::Release);
        if let Ok(mut guard) = self.worker.try_lock()
            && let Some(w) = guard.take()
        {
            let _ = w.shutdown_tx.send(true);
            w.handle.abort();
            #[cfg(unix)]
            if let Some(uds_path) = w.owned_uds_path {
                let _ = fs::remove_file(uds_path);
            }
        }
    }
}

impl TelemetrySource for SuricataSource {
    fn source_kind(&self) -> SourceKind {
        SourceKind::Suricata
    }

    fn source_instance(&self) -> &str {
        &self.config.source_instance
    }

    fn poll_batch(
        &self,
        max_events: usize,
    ) -> BoxFuture<'_, Result<Vec<EventEnvelope>, CoreError>> {
        Box::pin(async move {
            let mut guard = self.buffer.lock().await;
            if !self.healthy.load(Ordering::Acquire) && guard.is_empty() {
                return Err(CoreError::BackendUnavailable(
                    "Suricata EVE ingestion loop is not running".to_owned(),
                ));
            }
            let count = max_events.min(guard.len());
            Ok(guard.drain(..count).collect())
        })
    }

    fn health_status(&self) -> BoxFuture<'_, Result<bool, CoreError>> {
        Box::pin(async move { Ok(self.healthy.load(Ordering::Acquire)) })
    }
}

#[derive(Clone)]
struct PipelineContext {
    config: SuricataConfig,
    buffer: Arc<Mutex<VecDeque<EventEnvelope>>>,
    healthy: Arc<AtomicBool>,
    rejected_lines: Arc<AtomicU64>,
    vault: Option<Arc<dyn ArtifactVault>>,
    cursor_store: Option<Arc<CursorDedupStore>>,
    rate_limiter: Option<Arc<SourceRateLimiter>>,
}

impl PipelineContext {
    async fn process_raw_line(&self, raw: &[u8]) {
        let stripped = strip_trailing_crlf(raw);
        if stripped.is_empty() {
            return;
        }
        if let Err(err) = check_line_bytes(stripped.len(), self.config.max_line_bytes) {
            self.rejected_lines.fetch_add(1, Ordering::Release);
            tracing::warn!(source = %self.config.source_instance, error = %err, "rejected oversized Suricata EVE line");
            return;
        }
        let Ok(line_str) = std::str::from_utf8(stripped) else {
            self.rejected_lines.fetch_add(1, Ordering::Release);
            tracing::warn!(source = %self.config.source_instance, "rejected non-UTF8 Suricata EVE line");
            return;
        };
        if line_str.trim().is_empty() {
            return;
        }

        let mut input = match build_eve_normalization_input(
            line_str,
            &self.config,
            Utc::now(),
            true,
        ) {
            Ok(Some(norm)) => norm,
            Ok(None) => return,
            Err(err) => {
                self.rejected_lines.fetch_add(1, Ordering::Release);
                tracing::warn!(source = %self.config.source_instance, error = %err, "rejected malformed Suricata EVE line");
                return;
            }
        };

        let priority = severity_to_bus_priority(input.severity);
        if let Some(limiter) = &self.rate_limiter
            && matches!(
                limiter.admit_with_priority(&self.config.source_instance, priority, 1),
                RateDecision::Throttled { .. }
            )
        {
            self.rejected_lines.fetch_add(1, Ordering::Release);
            return;
        }

        if let Some(vault) = &self.vault {
            match vault.store(stripped, priority).await {
                Ok(artifact_id) => input.raw_ref = Some(artifact_id),
                Err(err) => {
                    tracing::warn!(source = %self.config.source_instance, error = %err, "failed to store raw Suricata EVE line in ArtifactVault");
                }
            }
        }

        match normalize_event(input) {
            Ok(envelope) => {
                let mut guard = self.buffer.lock().await;
                if guard.len() >= MAX_BUFFERED_EVENTS {
                    guard.pop_front();
                }
                guard.push_back(envelope);
            }
            Err(err) => {
                self.rejected_lines.fetch_add(1, Ordering::Release);
                tracing::warn!(source = %self.config.source_instance, error = %err, "failed to seal Suricata EventEnvelope");
            }
        }
    }
}

fn strip_trailing_crlf(mut bytes: &[u8]) -> &[u8] {
    while let Some(&last) = bytes.last() {
        if last == b'\n' || last == b'\r' {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    prefix: Option<(u64, u64)>,
}

impl FileIdentity {
    fn from_path_and_offset(path: &Path, meta: &fs::Metadata, offset: u64) -> Self {
        let prefix = compute_prefix_tag(path, meta, offset);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                dev: meta.dev(),
                ino: meta.ino(),
                prefix,
            }
        }
        #[cfg(not(unix))]
        {
            Self { prefix }
        }
    }

    fn rotated_from(&self, current: &Self) -> bool {
        #[cfg(unix)]
        if self.dev != current.dev || self.ino != current.ino {
            return true;
        }
        if let (Some((len_a, tag_a)), Some((len_b, tag_b))) = (self.prefix, current.prefix)
            && len_a == len_b
            && tag_a != tag_b
        {
            return true;
        }
        false
    }
}

fn compute_prefix_tag(path: &Path, meta: &fs::Metadata, offset: u64) -> Option<(u64, u64)> {
    let pfx_len = offset.min(256);
    if pfx_len == 0 || meta.len() < pfx_len {
        return None;
    }
    read_prefix_tag(path, pfx_len)
}

fn read_prefix_tag(path: &Path, pfx_len: u64) -> Option<(u64, u64)> {
    use sha2::{Digest, Sha256};

    let len = usize::try_from(pfx_len).ok()?;
    let mut file = File::open(path).ok()?;
    let mut buf = vec![0u8; len];
    file.read_exact(&mut buf).ok()?;
    let digest = Sha256::digest(&buf);
    let tag = u64::from_le_bytes(digest[..8].try_into().ok()?);
    Some((pfx_len, tag))
}

struct EveTailState {
    base_key: String,
    epoch: u64,
    offset: u64,
    identity: Option<FileIdentity>,
    skipping_oversized: bool,
}

impl EveTailState {
    fn load(
        base_key: String,
        path: &Path,
        cursor_store: Option<&CursorDedupStore>,
    ) -> Result<Self, IngestError> {
        let mut state = Self {
            base_key,
            epoch: 0,
            offset: 0,
            identity: None,
            skipping_oversized: false,
        };

        if let Some(store) = cursor_store {
            state.epoch = store.get_cursor(&state.epoch_key())?.unwrap_or(0);
            state.offset = store
                .get_cursor(&state.offset_key(state.epoch))?
                .unwrap_or(0);
            #[cfg(unix)]
            let saved_ino = store.get_cursor(&state.ino_key(state.epoch))?;
            #[cfg(not(unix))]
            let saved_ino: Option<u64> = None;
            let saved_pfx_len = store.get_cursor(&state.pfx_len_key(state.epoch))?;
            let saved_pfx_tag = store.get_cursor(&state.pfx_tag_key(state.epoch))?;

            if let Ok(meta) = fs::metadata(path) {
                let current_id = FileIdentity::from_path_and_offset(path, &meta, state.offset);
                #[cfg(unix)]
                let ino_changed = saved_ino.is_some_and(|ino| ino != current_id.ino);
                #[cfg(not(unix))]
                let ino_changed = false;
                let pfx_changed = match (saved_pfx_len, saved_pfx_tag) {
                    (Some(len), Some(tag)) if len > 0 && meta.len() >= len => {
                        read_prefix_tag(path, len).is_some_and(|(_, cur_tag)| cur_tag != tag)
                    }
                    _ => false,
                };

                if meta.len() < state.offset || ino_changed || pfx_changed {
                    state.advance_generation(Some(current_id), Some(store))?;
                } else {
                    state.identity = Some(current_id);
                    #[cfg(unix)]
                    if saved_ino.is_none() {
                        let _ = store.advance_cursor(&state.ino_key(state.epoch), current_id.ino);
                    }
                }
            }
        } else if let Ok(meta) = fs::metadata(path) {
            state.identity = Some(FileIdentity::from_path_and_offset(path, &meta, 0));
        }

        Ok(state)
    }

    fn epoch_key(&self) -> String {
        format!("{}:gen", self.base_key)
    }

    fn offset_key(&self, epoch: u64) -> String {
        format!("{}:g{epoch}:offset", self.base_key)
    }

    #[cfg(unix)]
    fn ino_key(&self, epoch: u64) -> String {
        format!("{}:g{epoch}:ino", self.base_key)
    }

    fn pfx_len_key(&self, epoch: u64) -> String {
        format!("{}:g{epoch}:pfx_len", self.base_key)
    }

    fn pfx_tag_key(&self, epoch: u64) -> String {
        format!("{}:g{epoch}:pfx_tag", self.base_key)
    }

    fn advance_generation(
        &mut self,
        new_identity: Option<FileIdentity>,
        cursor_store: Option<&CursorDedupStore>,
    ) -> Result<(), IngestError> {
        self.epoch = self.epoch.saturating_add(1);
        self.offset = 0;
        self.identity = new_identity.map(|mut id| {
            id.prefix = None;
            id
        });
        self.skipping_oversized = false;
        if let Some(store) = cursor_store {
            store.advance_cursor(&self.epoch_key(), self.epoch)?;
            store.advance_cursor(&self.offset_key(self.epoch), 0)?;
            #[cfg(unix)]
            if let Some(id) = new_identity {
                store.advance_cursor(&self.ino_key(self.epoch), id.ino)?;
            }
        }
        Ok(())
    }

    fn persist_progress(
        &mut self,
        path: &Path,
        meta: &fs::Metadata,
        cursor_store: Option<&CursorDedupStore>,
    ) {
        if self.offset > 0
            && self.identity.as_ref().is_some_and(|id| id.prefix.is_none())
            && let Some((pfx_len, pfx_tag)) = compute_prefix_tag(path, meta, self.offset)
        {
            if let Some(id) = &mut self.identity {
                id.prefix = Some((pfx_len, pfx_tag));
            }
            if let Some(store) = cursor_store {
                let _ = store.advance_cursor(&self.pfx_len_key(self.epoch), pfx_len);
                let _ = store.advance_cursor(&self.pfx_tag_key(self.epoch), pfx_tag);
            }
        }
        if let Some(store) = cursor_store
            && let Err(err) = store.advance_cursor(&self.offset_key(self.epoch), self.offset)
        {
            tracing::warn!(key = %self.base_key, offset = self.offset, error = %err, "failed to persist Suricata EVE cursor");
        }
    }
}

async fn start_eve_file_worker(
    path: &Path,
    pipeline: PipelineContext,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<RunningWorker, IngestError> {
    let abs_path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let parent = abs_path.parent().ok_or_else(|| IngestError::Validation {
        field: "eve_file".to_owned(),
        reason: "eve.json path must have a parent directory".to_owned(),
    })?;
    if !parent.is_dir() {
        return Err(IngestError::Io(std::io::Error::new(
            ErrorKind::NotFound,
            format!("EVE parent directory `{}` does not exist", parent.display()),
        )));
    }
    let file_name = abs_path
        .file_name()
        .ok_or_else(|| IngestError::Validation {
            field: "eve_file".to_owned(),
            reason: "eve.json path must have a file name".to_owned(),
        })?
        .to_os_string();
    let canonical_parent = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    let canonical_file = canonical_parent.join(&file_name);

    let base_key = format!(
        "suricata:eve:{}:{}",
        pipeline.config.source_instance,
        canonical_file.display()
    );
    let mut tail_state = EveTailState::load(base_key, &abs_path, pipeline.cursor_store.as_deref())?;

    let (fs_tx, mut fs_rx) = mpsc::unbounded_channel::<notify::Result<NotifyEvent>>();
    let watcher_cfg = notify::Config::default().with_poll_interval(pipeline.config.poll_interval);
    let mut watcher = notify::RecommendedWatcher::new(
        move |res| {
            let _ = fs_tx.send(res);
        },
        watcher_cfg,
    )
    .map_err(|e| IngestError::Io(std::io::Error::other(e.to_string())))?;
    watcher
        .watch(parent, RecursiveMode::NonRecursive)
        .map_err(|e| IngestError::Io(std::io::Error::other(e.to_string())))?;

    // Drain any complete lines already present before returning from start().
    read_eve_file_updates(&abs_path, &mut tail_state, &pipeline).await;

    let poll_interval = pipeline.config.poll_interval;
    let handle = tokio::spawn(async move {
        let _keep_watcher = watcher;
        let mut tick = tokio::time::interval(poll_interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                maybe_ev = fs_rx.recv() => {
                    match maybe_ev {
                        Some(Ok(ev)) => {
                            let mut relevant = ev.paths.is_empty()
                                || ev.paths.iter().any(|p| p == &abs_path || p == &canonical_file || p.file_name() == Some(file_name.as_os_str()));
                            while let Ok(next_ev) = fs_rx.try_recv() {
                                if let Ok(ev2) = next_ev
                                    && (ev2.paths.is_empty() || ev2.paths.iter().any(|p| p == &abs_path || p == &canonical_file || p.file_name() == Some(file_name.as_os_str())))
                                {
                                    relevant = true;
                                }
                            }
                            if relevant {
                                read_eve_file_updates(&abs_path, &mut tail_state, &pipeline).await;
                            }
                        }
                        Some(Err(err)) => {
                            tracing::warn!(error = %err, "notify watcher error on Suricata EVE directory");
                        }
                        None => break,
                    }
                }
                _ = tick.tick() => {
                    read_eve_file_updates(&abs_path, &mut tail_state, &pipeline).await;
                }
            }
        }
    });

    Ok(RunningWorker {
        shutdown_tx,
        handle,
        #[cfg(unix)]
        owned_uds_path: None,
    })
}

async fn read_eve_file_updates(path: &Path, state: &mut EveTailState, pipeline: &PipelineContext) {
    let Ok(mut file) = File::open(path) else {
        return;
    };
    let Ok(meta) = file.metadata() else {
        return;
    };
    let check_len = state
        .identity
        .and_then(|id| id.prefix.map(|(len, _)| len))
        .unwrap_or(0);
    let current_id = FileIdentity::from_path_and_offset(path, &meta, check_len);
    let rotated = state
        .identity
        .is_some_and(|prev| prev.rotated_from(&current_id));
    let truncated = meta.len() < state.offset;

    if rotated || truncated {
        if let Err(err) =
            state.advance_generation(Some(current_id), pipeline.cursor_store.as_deref())
        {
            tracing::warn!(error = %err, "failed to advance Suricata EVE rotation generation");
            state.epoch = state.epoch.saturating_add(1);
            state.offset = 0;
            state.identity = Some(FileIdentity {
                prefix: None,
                ..current_id
            });
            state.skipping_oversized = false;
        }
    } else if state.identity.is_none() {
        state.identity = Some(current_id);
        #[cfg(unix)]
        if let Some(store) = pipeline.cursor_store.as_deref() {
            let _ = store.advance_cursor(&state.ino_key(state.epoch), current_id.ino);
        }
    }

    if file.seek(SeekFrom::Start(state.offset)).is_err() {
        return;
    }

    let initial_offset = state.offset;
    let mut pending = Vec::new();
    let mut buf = vec![0u8; EVE_READ_CHUNK_BYTES];

    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        pending.extend_from_slice(&buf[..n]);

        while let Some(nl_pos) = pending.iter().position(|&b| b == b'\n') {
            let advance = (nl_pos + 1) as u64;
            if state.skipping_oversized {
                state.offset = state.offset.saturating_add(advance);
                state.skipping_oversized = false;
            } else {
                let line_bytes = &pending[..nl_pos];
                pipeline.process_raw_line(line_bytes).await;
                state.offset = state.offset.saturating_add(advance);
            }
            pending.drain(..=nl_pos);
        }

        if pending.len() > pipeline.config.max_line_bytes {
            pipeline.rejected_lines.fetch_add(1, Ordering::Release);
            state.offset = state.offset.saturating_add(pending.len() as u64);
            state.skipping_oversized = true;
            pending.clear();
        }
    }

    if state.offset != initial_offset {
        state.persist_progress(path, &meta, pipeline.cursor_store.as_deref());
    }
}

#[cfg(not(unix))]
async fn start_unix_stream_worker(
    _path: &Path,
    _pipeline: PipelineContext,
    _shutdown_tx: watch::Sender<bool>,
    _shutdown_rx: watch::Receiver<bool>,
) -> Result<RunningWorker, IngestError> {
    Err(IngestError::Validation {
        field: "unix_stream".to_owned(),
        reason: "Suricata unix_stream transport is unsupported on non-Unix platforms".to_owned(),
    })
}

#[cfg(unix)]
async fn start_unix_stream_worker(
    path: &Path,
    pipeline: PipelineContext,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<RunningWorker, IngestError> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use tokio::net::{UnixListener, UnixStream};

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.is_dir()
    {
        return Err(IngestError::Io(std::io::Error::new(
            ErrorKind::NotFound,
            format!(
                "socket parent directory `{}` does not exist",
                parent.display()
            ),
        )));
    }

    let mut connect_stream: Option<UnixStream> = None;
    let mut listener: Option<UnixListener> = None;
    let mut owned_uds_path: Option<PathBuf> = None;

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(IngestError::Validation {
                field: "unix_stream".to_owned(),
                reason: "UnixStream socket path must not be a symlink".to_owned(),
            });
        }
        match UnixStream::connect(path).await {
            Ok(stream) => {
                connect_stream = Some(stream);
            }
            Err(err)
                if err.kind() == ErrorKind::ConnectionRefused && meta.file_type().is_socket() =>
            {
                fs::remove_file(path)?;
            }
            Err(err) => return Err(IngestError::Io(err)),
        }
    }

    if connect_stream.is_none() {
        let bound = UnixListener::bind(path)?;
        if let Err(err) = fs::set_permissions(path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(path);
            return Err(IngestError::Io(err));
        }
        owned_uds_path = Some(path.to_path_buf());
        listener = Some(bound);
    }

    let handle = tokio::spawn(async move {
        if let Some(stream) = connect_stream {
            consume_unix_eve_stream(stream, &pipeline, &mut shutdown_rx).await;
            return;
        }
        let Some(listener) = listener else {
            return;
        };
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            let pipe = pipeline.clone();
                            let mut conn_shutdown = shutdown_rx.clone();
                            tokio::spawn(async move {
                                consume_unix_eve_stream(stream, &pipe, &mut conn_shutdown).await;
                            });
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "UnixStream accept error");
                            break;
                        }
                    }
                }
            }
        }
    });

    Ok(RunningWorker {
        shutdown_tx,
        handle,
        owned_uds_path,
    })
}

#[cfg(unix)]
async fn consume_unix_eve_stream(
    mut stream: tokio::net::UnixStream,
    pipeline: &PipelineContext,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    use tokio::io::AsyncReadExt;

    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 16 * 1024];
    let mut skipping_oversized = false;

    loop {
        let read_res = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return;
                }
                continue;
            }
            res = stream.read(&mut chunk) => res,
        };
        match read_res {
            Ok(0) => {
                drain_framed_eve_buffer(&mut buf, &mut skipping_oversized, pipeline, true).await;
                break;
            }
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                drain_framed_eve_buffer(&mut buf, &mut skipping_oversized, pipeline, false).await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "UnixStream read error");
                break;
            }
        }
    }
}

#[cfg(unix)]
async fn drain_framed_eve_buffer(
    buf: &mut Vec<u8>,
    skipping_oversized: &mut bool,
    pipeline: &PipelineContext,
    eof: bool,
) {
    loop {
        if *skipping_oversized {
            if let Some(nl_pos) = buf.iter().position(|&b| b == b'\n') {
                buf.drain(..=nl_pos);
                *skipping_oversized = false;
            } else {
                buf.clear();
                break;
            }
        }

        while buf.first().is_some_and(|b| *b == b'\n' || *b == b'\r') {
            buf.remove(0);
        }
        if buf.is_empty() {
            break;
        }

        // 1. 4-byte big-endian length prefix (never starts with `{` or ASCII digit when payload < 16 MiB)
        if buf[0] == 0 {
            if buf.len() < 4 {
                break;
            }
            let frame_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            if frame_len > pipeline.config.max_line_bytes {
                pipeline.rejected_lines.fetch_add(1, Ordering::Release);
                tracing::warn!(
                    frame_len,
                    max = pipeline.config.max_line_bytes,
                    "oversized BE UDS EVE frame"
                );
                buf.clear();
                break;
            }
            if buf.len() < 4 + frame_len {
                break;
            }
            let payload: Vec<u8> = buf.drain(..4 + frame_len).skip(4).collect();
            pipeline.process_raw_line(&payload).await;
            continue;
        }

        // 2. Octet-counted `<len> <json>` frame
        if buf[0].is_ascii_digit()
            && let Some(space_pos) = buf.iter().take(16).position(|&b| b == b' ')
            && let Ok(len_str) = std::str::from_utf8(&buf[..space_pos])
            && let Ok(frame_len) = len_str.parse::<usize>()
        {
            if frame_len > pipeline.config.max_line_bytes {
                pipeline.rejected_lines.fetch_add(1, Ordering::Release);
                tracing::warn!(
                    frame_len,
                    max = pipeline.config.max_line_bytes,
                    "oversized octet-counted UDS EVE frame"
                );
                buf.clear();
                break;
            }
            let frame_start = space_pos + 1;
            if buf.len() < frame_start + frame_len {
                break;
            }
            let payload: Vec<u8> = buf
                .drain(..frame_start + frame_len)
                .skip(frame_start)
                .collect();
            pipeline.process_raw_line(&payload).await;
            continue;
        }

        // 3. Newline-delimited JSON
        if let Some(nl_pos) = buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = buf.drain(..=nl_pos).collect();
            pipeline.process_raw_line(&line).await;
            continue;
        }

        if buf.len() > pipeline.config.max_line_bytes {
            pipeline.rejected_lines.fetch_add(1, Ordering::Release);
            *skipping_oversized = true;
            buf.clear();
            break;
        }

        if eof {
            let rest = std::mem::take(buf);
            pipeline.process_raw_line(&rest).await;
        }
        break;
    }
}

async fn start_redis_stream_worker(
    url: &str,
    stream_key: &str,
    group: &str,
    consumer: &str,
    pipeline: PipelineContext,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<RunningWorker, IngestError> {
    use redis::AsyncCommands;
    use redis::streams::{StreamReadOptions, StreamReadReply};

    let client = redis::Client::open(url).map_err(|e| IngestError::Validation {
        field: "redis.url".to_owned(),
        reason: e.to_string(),
    })?;
    let mut con = client
        .get_multiplexed_async_connection()
        .await
        .map_err(|e| {
            IngestError::Core(CoreError::BackendUnavailable(format!(
                "redis connect failed: {e}"
            )))
        })?;

    let group_res: redis::RedisResult<()> =
        con.xgroup_create_mkstream(stream_key, group, "0").await;
    if let Err(err) = group_res
        && !err.to_string().contains("BUSYGROUP")
    {
        return Err(IngestError::Core(CoreError::BackendUnavailable(format!(
            "redis XGROUP CREATE failed: {err}"
        ))));
    }

    let stream_key = stream_key.to_owned();
    let group = group.to_owned();
    let consumer = consumer.to_owned();
    let block_ms =
        usize::try_from(pipeline.config.poll_interval.as_millis().clamp(10, 500)).unwrap_or(250);

    let handle = tokio::spawn(async move {
        let opts = StreamReadOptions::default()
            .group(&group, &consumer)
            .count(64)
            .block(block_ms);

        let keys = [stream_key.as_str()];
        let ids = [">"];

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let read_res = tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = con.xread_options::<_, _, Option<StreamReadReply>>(&keys, &ids, &opts) => res,
            };

            match read_res {
                Ok(Some(reply)) => {
                    let mut ack_ids = Vec::new();
                    for key_entry in reply.keys {
                        for stream_id in key_entry.ids {
                            if let Some(payload) = extract_redis_eve_payload(&stream_id.map) {
                                pipeline.process_raw_line(payload.as_bytes()).await;
                            } else {
                                pipeline.rejected_lines.fetch_add(1, Ordering::Release);
                            }
                            ack_ids.push(stream_id.id);
                        }
                    }
                    if !ack_ids.is_empty()
                        && let Err(err) = con
                            .xack::<_, _, _, usize>(&stream_key, &group, &ack_ids)
                            .await
                    {
                        tracing::warn!(error = %err, "redis XACK failed");
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(error = %err, "redis XREADGROUP error");
                    pipeline.healthy.store(false, Ordering::Release);
                    break;
                }
            }
        }
    });

    Ok(RunningWorker {
        shutdown_tx,
        handle,
        #[cfg(unix)]
        owned_uds_path: None,
    })
}

fn extract_redis_eve_payload(map: &HashMap<String, redis::Value>) -> Option<String> {
    for candidate in [
        "event", "eve", "message", "payload", "data", "json", "record",
    ] {
        if let Some(val) = map.get(candidate)
            && let Ok(s) = redis::from_redis_value_ref::<String>(val)
        {
            return Some(s);
        }
    }
    if map.len() == 1
        && let Some(val) = map.values().next()
        && let Ok(s) = redis::from_redis_value_ref::<String>(val)
    {
        return Some(s);
    }
    for val in map.values() {
        if let Ok(s) = redis::from_redis_value_ref::<String>(val)
            && s.trim_start().starts_with('{')
        {
            return Some(s);
        }
    }
    None
}

/// Backward-compatible alias for [`SuricataSocketContainmentActuator`].
pub type SuricataSocketActuator = SuricataSocketContainmentActuator;

/// Policy-gated `ContainmentActuator` wrapping Suricata's `suricatasc` Unix command socket.
pub struct SuricataSocketContainmentActuator {
    socket_path: PathBuf,
    kill_switch: Option<Arc<AtomicKillSwitch>>,
    approval_gate: Option<Arc<PolicyApprovalGate>>,
    protected_assets: Option<ProtectedAssets>,
    command_timeout: Duration,
    suricata_handshake: bool,
    active_hostbits: Mutex<HashMap<(Uuid, String), String>>,
    consumed_once_tickets: Mutex<HashSet<Uuid>>,
}

impl SuricataSocketContainmentActuator {
    /// Creates a new `SuricataSocketContainmentActuator` targeting `socket_path`.
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            kill_switch: None,
            approval_gate: None,
            protected_assets: None,
            command_timeout: DEFAULT_ACTUATOR_TIMEOUT,
            suricata_handshake: false,
            active_hostbits: Mutex::new(HashMap::new()),
            consumed_once_tickets: Mutex::new(HashSet::new()),
        }
    }

    /// Attaches an `AtomicKillSwitch` checked prior to containment execution.
    pub fn with_kill_switch(mut self, kill_switch: Arc<AtomicKillSwitch>) -> Self {
        self.kill_switch = Some(kill_switch);
        self
    }

    /// Attaches a `PolicyApprovalGate` to synchronize kill-switch invalidations.
    pub fn with_approval_gate(mut self, gate: Arc<PolicyApprovalGate>) -> Self {
        self.approval_gate = Some(gate);
        self
    }

    /// Attaches a `ProtectedAssets` registry blocking containment on high-value assets.
    pub fn with_protected_assets(mut self, protected: ProtectedAssets) -> Self {
        self.protected_assets = Some(protected);
        self
    }

    /// Overrides the Unix socket command round-trip timeout.
    pub fn with_command_timeout(mut self, timeout: Duration) -> Self {
        self.command_timeout = timeout;
        self
    }

    /// Enables the `{"version":"0.2"}` preamble expected by interactive `suricatasc` servers.
    pub fn with_suricata_handshake(mut self, enabled: bool) -> Self {
        self.suricata_handshake = enabled;
        self
    }

    /// Returns the configured command socket path.
    pub fn socket_path(&self) -> &PathBuf {
        &self.socket_path
    }

    fn check_kill_switch(&self) -> Result<(), CoreError> {
        if let Some(ks) = &self.kill_switch
            && ks.is_tripped()
        {
            return Err(CoreError::KillSwitchActive);
        }
        if let Some(gate) = &self.approval_gate {
            gate.sync_kill_switch()?;
        }
        Ok(())
    }

    async fn verify_apply_policy(
        &self,
        intent: &ContainmentIntent,
        ticket: Option<&ApprovalTicket>,
    ) -> Result<(), CoreError> {
        self.check_kill_switch()?;

        if intent.target.trim().is_empty() {
            return Err(CoreError::Validation {
                field: "target".to_owned(),
                reason: "containment target must not be empty".to_owned(),
            });
        }
        if intent.rollback_token.trim().is_empty() {
            return Err(CoreError::Validation {
                field: "rollback_token".to_owned(),
                reason: "rollback_token is mandatory before containment execution".to_owned(),
            });
        }
        if let Some(protected) = &self.protected_assets
            && protected.is_protected(&intent.target)
        {
            return Err(CoreError::PolicyViolation {
                rule: "protected_assets".to_owned(),
                reason: format!("target `{}` is protected from containment", intent.target),
            });
        }

        let Some(ticket) = ticket else {
            return Err(CoreError::ApprovalDenied {
                reason: "suricatasc containment requires an ApprovalTicket".to_owned(),
            });
        };
        if ticket.revoked {
            return Err(CoreError::ApprovalDenied {
                reason: "approval ticket has been revoked".to_owned(),
            });
        }
        if Utc::now() > ticket.expiry_utc {
            return Err(CoreError::ApprovalExpired);
        }
        ticket.verify_integrity()?;

        if ticket.operator_id != AUTONOMOUS_POLICY_OPERATOR_ID {
            validate_human_operator_id(&ticket.operator_id)?;
        }
        if let Some(ks) = &self.kill_switch
            && let Some(sig) = ks.last_signal()
            && ticket.issued_at <= sig.triggered_at
        {
            return Err(CoreError::ApprovalDenied {
                reason: "approval ticket invalidated by KillSwitch".to_owned(),
            });
        }

        if ticket.operation_kind != intent.operation_kind {
            return Err(CoreError::TicketMismatch {
                reason: "operation_kind mismatch".to_owned(),
            });
        }
        if ticket.target != intent.target {
            return Err(CoreError::TicketMismatch {
                reason: "target mismatch".to_owned(),
            });
        }
        if let Some(tid) = intent.ticket_id
            && tid != ticket.ticket_id
        {
            return Err(CoreError::TicketMismatch {
                reason: "intent.ticket_id mismatch".to_owned(),
            });
        }
        if matches!(ticket.scope, ApprovalScope::AllowOnce)
            && self
                .consumed_once_tickets
                .lock()
                .await
                .contains(&ticket.ticket_id)
        {
            return Err(CoreError::ApprovalDenied {
                reason: "AllowOnce approval ticket has already been applied".to_owned(),
            });
        }
        Ok(())
    }

    async fn send_socket_command(&self, payload: &Value) -> Result<Value, CoreError> {
        #[cfg(not(unix))]
        {
            let _ = payload;
            Err(CoreError::BackendUnavailable(
                "suricatasc Unix control socket is unsupported on non-Unix platforms".to_owned(),
            ))
        }
        #[cfg(unix)]
        {
            use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
            use tokio::net::UnixStream;

            let socket_path = &self.socket_path;
            let handshake = self.suricata_handshake;
            let op = async {
                let stream = UnixStream::connect(socket_path).await.map_err(|e| {
                    CoreError::BackendUnavailable(format!(
                        "suricatasc socket `{}` is unavailable: {e}",
                        socket_path.display()
                    ))
                })?;
                let (rd, mut wr) = stream.into_split();
                let mut reader = BufReader::new(rd);

                if handshake {
                    wr.write_all(br#"{"version":"0.2"}"#)
                        .await
                        .map_err(|e| CoreError::Transport(e.to_string()))?;
                    wr.write_all(b"\n")
                        .await
                        .map_err(|e| CoreError::Transport(e.to_string()))?;
                    wr.flush()
                        .await
                        .map_err(|e| CoreError::Transport(e.to_string()))?;
                    let mut hs_line = String::new();
                    reader
                        .read_line(&mut hs_line)
                        .await
                        .map_err(|e| CoreError::Transport(e.to_string()))?;
                    let hs_resp: Value = serde_json::from_str(hs_line.trim())?;
                    if !is_suricatasc_ok(&hs_resp) {
                        return Err(CoreError::Transport(format!(
                            "suricatasc handshake failed: {}",
                            hs_line.trim()
                        )));
                    }
                }

                let mut raw = serde_json::to_vec(payload)?;
                raw.push(b'\n');
                wr.write_all(&raw)
                    .await
                    .map_err(|e| CoreError::Transport(e.to_string()))?;
                wr.flush()
                    .await
                    .map_err(|e| CoreError::Transport(e.to_string()))?;

                let mut resp_line = String::new();
                let n = reader
                    .read_line(&mut resp_line)
                    .await
                    .map_err(|e| CoreError::Transport(e.to_string()))?;
                if n == 0 {
                    return Err(CoreError::Transport(
                        "suricatasc closed connection without response".to_owned(),
                    ));
                }
                let resp: Value = serde_json::from_str(resp_line.trim())?;
                Ok(resp)
            };

            tokio::time::timeout(self.command_timeout, op)
                .await
                .map_err(|_| {
                    CoreError::Transport(format!(
                        "suricatasc command timed out after {:?}",
                        self.command_timeout
                    ))
                })?
        }
    }
}

#[cfg(unix)]
fn is_suricatasc_ok(resp: &Value) -> bool {
    resp.get("return")
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("OK"))
}

#[cfg(not(unix))]
fn is_suricatasc_ok(_resp: &Value) -> bool {
    false
}

impl ContainmentActuator for SuricataSocketContainmentActuator {
    fn actuator_kind(&self) -> ActuatorKind {
        ActuatorKind::SuricataSocket
    }

    fn dry_run_healthcheck<'a>(
        &'a self,
        intent: &'a ContainmentIntent,
    ) -> BoxFuture<'a, Result<ContainmentReceipt, CoreError>> {
        Box::pin(async move {
            self.check_kill_switch()?;
            if intent.target.trim().is_empty() {
                return Err(CoreError::Validation {
                    field: "target".to_owned(),
                    reason: "containment target must not be empty".to_owned(),
                });
            }
            let cmd = serde_json::json!({ "command": "version" });
            let resp = self.send_socket_command(&cmd).await?;
            let outcome = if is_suricatasc_ok(&resp) {
                ContainmentOutcome::DryRunPassed
            } else {
                ContainmentOutcome::DryRunFailed
            };
            Ok(ContainmentReceipt {
                intent_id: intent.intent_id,
                actuator_kind: ActuatorKind::SuricataSocket,
                target: intent.target.clone(),
                outcome,
                rollback_token: intent.rollback_token.clone(),
                executed_at: Utc::now(),
                detail: resp.to_string(),
            })
        })
    }

    fn apply<'a>(
        &'a self,
        intent: &'a ContainmentIntent,
        ticket: Option<&'a ApprovalTicket>,
    ) -> BoxFuture<'a, Result<ContainmentReceipt, CoreError>> {
        Box::pin(async move {
            self.verify_apply_policy(intent, ticket).await?;
            let ticket_to_consume = ticket
                .filter(|t| matches!(t.scope, ApprovalScope::AllowOnce))
                .map(|t| t.ticket_id);

            let ip: IpAddr = intent
                .target
                .trim()
                .parse()
                .map_err(|_| CoreError::Validation {
                    field: "target".to_owned(),
                    reason: format!(
                        "suricatasc add-hostbit requires valid IP target, got `{}`",
                        intent.target
                    ),
                })?;
            let hostbit = intent
                .parameters
                .get("hostbit")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_HOSTBIT_NAME)
                .to_owned();
            let expire = intent.ttl_secs.unwrap_or(DEFAULT_HOSTBIT_EXPIRE_SECS);

            let cmd = serde_json::json!({
                "command": "add-hostbit",
                "arguments": {
                    "ipaddress": ip.to_string(),
                    "hostbit": hostbit,
                    "expire": expire,
                }
            });
            let resp = self.send_socket_command(&cmd).await?;
            if !is_suricatasc_ok(&resp) {
                return Ok(ContainmentReceipt {
                    intent_id: intent.intent_id,
                    actuator_kind: ActuatorKind::SuricataSocket,
                    target: intent.target.clone(),
                    outcome: ContainmentOutcome::Rejected,
                    rollback_token: intent.rollback_token.clone(),
                    executed_at: Utc::now(),
                    detail: resp.to_string(),
                });
            }

            if let Some(tid) = ticket_to_consume {
                self.consumed_once_tickets.lock().await.insert(tid);
            }
            self.active_hostbits
                .lock()
                .await
                .insert((intent.intent_id, intent.rollback_token.clone()), hostbit);

            Ok(ContainmentReceipt {
                intent_id: intent.intent_id,
                actuator_kind: ActuatorKind::SuricataSocket,
                target: intent.target.clone(),
                outcome: ContainmentOutcome::Applied,
                rollback_token: intent.rollback_token.clone(),
                executed_at: Utc::now(),
                detail: resp.to_string(),
            })
        })
    }

    fn rollback_or_compensate<'a>(
        &'a self,
        receipt: &'a ContainmentReceipt,
    ) -> BoxFuture<'a, Result<ContainmentReceipt, CoreError>> {
        Box::pin(async move {
            if receipt.rollback_token.trim().is_empty() {
                return Err(CoreError::Validation {
                    field: "rollback_token".to_owned(),
                    reason: "rollback_token is required".to_owned(),
                });
            }
            if receipt.target.trim().is_empty() {
                return Err(CoreError::Validation {
                    field: "target".to_owned(),
                    reason: "target is required for rollback".to_owned(),
                });
            }

            let hostbit = self
                .active_hostbits
                .lock()
                .await
                .remove(&(receipt.intent_id, receipt.rollback_token.clone()))
                .unwrap_or_else(|| DEFAULT_HOSTBIT_NAME.to_owned());

            let cmd = serde_json::json!({
                "command": "remove-hostbit",
                "arguments": {
                    "ipaddress": receipt.target.trim(),
                    "hostbit": hostbit,
                }
            });
            let resp = self.send_socket_command(&cmd).await?;
            if !is_suricatasc_ok(&resp) {
                return Err(CoreError::Transport(format!(
                    "suricatasc remove-hostbit failed: {resp}"
                )));
            }

            Ok(ContainmentReceipt {
                intent_id: receipt.intent_id,
                actuator_kind: ActuatorKind::SuricataSocket,
                target: receipt.target.clone(),
                outcome: ContainmentOutcome::RolledBack,
                rollback_token: receipt.rollback_token.clone(),
                executed_at: Utc::now(),
                detail: resp.to_string(),
            })
        })
    }
}
