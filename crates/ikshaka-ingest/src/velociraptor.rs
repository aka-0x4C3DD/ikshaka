use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use ikshaka_bus::PriorityEventBus;
use ikshaka_core::{
    ActuatorKind, ApprovalGate, ApprovalRequest, ApprovalScope, ApprovalTicket, ArtifactVault,
    BlastRadiusTier, BoxFuture, BusMessage, BusPayload, ContainmentActuator, ContainmentIntent,
    ContainmentOutcome, ContainmentReceipt, CoreError, EntityKind, EntityRef, EventBus,
    EventEnvelope, KillSwitch, NetworkTuple, ProcessContext, RedactionState, Severity, SourceKind,
    TelemetrySource, canonical_json_sha256, sha256_hex,
};
use ikshaka_policy::{AtomicKillSwitch, PolicyApprovalGate, ProtectedAssets};
use ikshaka_storage::CursorDedupStore;
use rustls_pki_types::{CertificateDer, ServerName};
use serde_json::{Map, Value};
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Notify};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tonic::transport::{Channel, ClientTlsConfig, Endpoint};
use tonic::{Code, Request, Status};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::IngestError;
use crate::normalize::{
    EntityExtractionInput, IngestDispatcher, NormalizationInput, normalize_event, parse_severity,
    severity_to_bus_priority,
};
use crate::rate_limit::{RateDecision, SourceRateLimiter, check_frame_bytes};
use crate::tls::{build_mtls_client_config, build_tls_connector, tonic_client_mtls_config};

type HmacSha256 = Hmac<Sha256>;

const DEFAULT_BUFFER_CAPACITY: usize = 4_096;

/// Clean-room generated gRPC wire types and `API` client/server for Velociraptor `:8001`.
pub mod proto {
    tonic::include_proto!("proto");
}

/// Authorized client role derived from a verified mTLS leaf certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VelociraptorClientRole {
    ReadOnly,
    ReadWrite,
    Unauthorized,
}

/// Extracts Subject CommonName (`2.5.4.3`) and SAN `dNSName` (`2.5.29.17`) identities
/// from the leaf X.509 certificate in `certs`.
pub fn extract_mtls_client_identities(certs: &[CertificateDer<'static>]) -> Vec<String> {
    let Some(leaf) = certs.first() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    parse_x509_leaf_identities(leaf.as_ref(), &mut out);
    let mut dedup = Vec::new();
    let mut seen = HashSet::new();
    for id in out {
        let trimmed = id.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
            dedup.push(trimmed.to_owned());
        }
    }
    dedup
}

/// Classifies an optional mTLS peer certificate chain into `ReadOnly`, `ReadWrite`, or `Unauthorized`.
pub fn classify_mtls_role(
    certs: Option<&[CertificateDer<'static>]>,
    ro_identity: &str,
    rw_identity: &str,
) -> VelociraptorClientRole {
    let Some(chain) = certs else {
        return VelociraptorClientRole::Unauthorized;
    };
    let identities = extract_mtls_client_identities(chain);
    if identities.iter().any(|id| id == rw_identity) {
        VelociraptorClientRole::ReadWrite
    } else if identities.iter().any(|id| id == ro_identity) {
        VelociraptorClientRole::ReadOnly
    } else {
        VelociraptorClientRole::Unauthorized
    }
}

/// Enforces Velociraptor RO vs RW mTLS RBAC on an incoming `tonic::Request`.
pub fn authorize_velociraptor_rpc<T>(
    request: &Request<T>,
    require_write: bool,
    ro_identity: &str,
    rw_identity: &str,
) -> Result<VelociraptorClientRole, Status> {
    let certs = request.peer_certs();
    let role = classify_mtls_role(
        certs.as_deref().map(Vec::as_slice),
        ro_identity,
        rw_identity,
    );
    match role {
        VelociraptorClientRole::ReadWrite => Ok(role),
        VelociraptorClientRole::ReadOnly if !require_write => Ok(role),
        VelociraptorClientRole::ReadOnly => Err(Status::permission_denied(
            "read-only mTLS certificate is not authorized for Velociraptor hunt mutations",
        )),
        VelociraptorClientRole::Unauthorized => Err(Status::permission_denied(
            "missing or unauthorized mTLS client certificate identity",
        )),
    }
}

/// Extracts `hunt_id` from a `ContainmentReceipt` emitted by [`VelociraptorContainmentActuator`].
pub fn extract_hunt_id(receipt: &ContainmentReceipt) -> Option<&str> {
    for part in receipt.detail.split([';', ' ', ',']) {
        if let Some(id) = part.trim().strip_prefix("hunt_id=") {
            let trimmed = id.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

struct DerReader<'a> {
    bytes: &'a [u8],
}

impl<'a> DerReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn read_tlv(&mut self) -> Option<(u8, &'a [u8])> {
        let &tag = self.bytes.first()?;
        let &len_byte = self.bytes.get(1)?;
        let (len, hdr_len) = if len_byte < 0x80 {
            (usize::from(len_byte), 2usize)
        } else {
            let count = usize::from(len_byte & 0x7f);
            if count == 0 || count > 4 || self.bytes.len() < 2 + count {
                return None;
            }
            let mut len = 0usize;
            for &b in &self.bytes[2..2 + count] {
                len = (len << 8) | usize::from(b);
            }
            (len, 2 + count)
        };
        let end = hdr_len.checked_add(len)?;
        if end > self.bytes.len() {
            return None;
        }
        let val = &self.bytes[hdr_len..end];
        self.bytes = &self.bytes[end..];
        Some((tag, val))
    }
}

fn parse_x509_leaf_identities(der: &[u8], out: &mut Vec<String>) {
    let mut root = DerReader::new(der);
    let Some((0x30, cert_seq)) = root.read_tlv() else {
        return;
    };
    let mut cert = DerReader::new(cert_seq);
    let Some((0x30, tbs_bytes)) = cert.read_tlv() else {
        return;
    };
    let mut tbs = DerReader::new(tbs_bytes);

    // Optional explicit [0] version
    let Some((first_tag, first_val)) = tbs.read_tlv() else {
        return;
    };
    if first_tag == 0xA0 {
        // serialNumber
        if tbs.read_tlv().is_none() {
            return;
        }
    } else if first_tag != 0x02 {
        let _ = first_val;
        return;
    }

    // signature, issuer, validity
    for _ in 0..3 {
        if tbs.read_tlv().is_none() {
            return;
        }
    }

    // subject Name
    if let Some((0x30, subject_bytes)) = tbs.read_tlv() {
        extract_cn_from_name(subject_bytes, out);
    } else {
        return;
    }

    // subjectPublicKeyInfo + optional fields until [3] extensions
    while !tbs.is_empty() {
        let Some((tag, val)) = tbs.read_tlv() else {
            break;
        };
        if tag == 0xA3 {
            extract_san_dns_from_extensions(val, out);
            break;
        }
    }
}

fn extract_cn_from_name(subject_bytes: &[u8], out: &mut Vec<String>) {
    const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
    let mut name_reader = DerReader::new(subject_bytes);
    while let Some((0x31, rdn_bytes)) = name_reader.read_tlv() {
        let mut rdn = DerReader::new(rdn_bytes);
        while let Some((0x30, atv_bytes)) = rdn.read_tlv() {
            let mut atv = DerReader::new(atv_bytes);
            let Some((0x06, oid)) = atv.read_tlv() else {
                continue;
            };
            let Some((val_tag, val_bytes)) = atv.read_tlv() else {
                continue;
            };
            if oid == OID_CN
                && matches!(val_tag, 0x0C | 0x13 | 0x14 | 0x16)
                && let Ok(s) = std::str::from_utf8(val_bytes)
            {
                out.push(s.to_owned());
            }
        }
    }
}

fn extract_san_dns_from_extensions(ext_wrapper: &[u8], out: &mut Vec<String>) {
    const OID_SAN: &[u8] = &[0x55, 0x1D, 0x11];
    let mut wrapper = DerReader::new(ext_wrapper);
    let Some((0x30, exts_bytes)) = wrapper.read_tlv() else {
        return;
    };
    let mut exts = DerReader::new(exts_bytes);
    while let Some((0x30, ext_bytes)) = exts.read_tlv() {
        let mut ext = DerReader::new(ext_bytes);
        let Some((0x06, oid)) = ext.read_tlv() else {
            continue;
        };
        let Some((mut next_tag, mut next_val)) = ext.read_tlv() else {
            continue;
        };
        if next_tag == 0x01 {
            let Some((tag2, val2)) = ext.read_tlv() else {
                continue;
            };
            next_tag = tag2;
            next_val = val2;
        }
        if oid == OID_SAN && next_tag == 0x04 {
            let mut gn_seq = DerReader::new(next_val);
            if let Some((0x30, names_bytes)) = gn_seq.read_tlv() {
                let mut names = DerReader::new(names_bytes);
                while let Some((tag, val)) = names.read_tlv() {
                    if tag == 0x82
                        && let Ok(dns) = std::str::from_utf8(val)
                    {
                        out.push(dns.to_owned());
                    }
                }
            }
        }
    }
}

/// Configuration for the Velociraptor mTLS gRPC ingestion source and containment actuator.
#[derive(Debug, Clone)]
pub struct VelociraptorConfig {
    pub endpoint: String,
    pub domain_name: String,
    pub source_instance: String,
    pub tenant_scope: String,
    pub ca_pem: Vec<u8>,
    pub ro_cert_pem: Vec<u8>,
    pub ro_key_pem: Vec<u8>,
    pub rw_cert_pem: Option<Vec<u8>>,
    pub rw_key_pem: Option<Vec<u8>>,
    pub poll_vql: String,
    pub max_frame_bytes: usize,
}

impl Default for VelociraptorConfig {
    fn default() -> Self {
        Self {
            endpoint: "https://127.0.0.1:8001".to_owned(),
            domain_name: "localhost".to_owned(),
            source_instance: "velociraptor-01".to_owned(),
            tenant_scope: "default".to_owned(),
            ca_pem: Vec::new(),
            ro_cert_pem: Vec::new(),
            ro_key_pem: Vec::new(),
            rw_cert_pem: None,
            rw_key_pem: None,
            poll_vql: "SELECT * FROM watch_monitoring()".to_owned(),
            max_frame_bytes: 4 * 1024 * 1024,
        }
    }
}

impl VelociraptorConfig {
    /// Validates endpoint URL, non-empty identifiers, and frame budget.
    pub fn validate(&self) -> Result<(), IngestError> {
        let parsed = url::Url::parse(&self.endpoint).map_err(|e| IngestError::Validation {
            field: "endpoint".to_owned(),
            reason: format!("invalid URL: {e}"),
        })?;
        if parsed.scheme() != "https" {
            return Err(IngestError::Validation {
                field: "endpoint".to_owned(),
                reason: "Velociraptor gRPC endpoint must use https:// mTLS".to_owned(),
            });
        }
        if self.domain_name.trim().is_empty() {
            return Err(IngestError::Validation {
                field: "domain_name".to_owned(),
                reason: "must not be empty".to_owned(),
            });
        }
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
        if self.max_frame_bytes == 0 {
            return Err(IngestError::Validation {
                field: "max_frame_bytes".to_owned(),
                reason: "must be positive".to_owned(),
            });
        }
        Ok(())
    }

    /// Builds a read-only mTLS `ClientTlsConfig` for telemetry queries.
    pub fn ro_client_tls(&self) -> Result<ClientTlsConfig, IngestError> {
        if self.ca_pem.is_empty() || self.ro_cert_pem.is_empty() || self.ro_key_pem.is_empty() {
            return Err(IngestError::Tls(
                "Velociraptor RO mTLS credentials must be non-empty".to_owned(),
            ));
        }
        Ok(tonic_client_mtls_config(
            &self.ro_cert_pem,
            &self.ro_key_pem,
            &self.ca_pem,
            &self.domain_name,
        ))
    }

    /// Builds a read-write mTLS `ClientTlsConfig` restricted to policy-gated containment.
    pub fn rw_client_tls(&self) -> Result<ClientTlsConfig, IngestError> {
        let (Some(cert), Some(key)) = (&self.rw_cert_pem, &self.rw_key_pem) else {
            return Err(IngestError::Tls(
                "Velociraptor RW mTLS credentials are not configured".to_owned(),
            ));
        };
        if self.ca_pem.is_empty() || cert.is_empty() || key.is_empty() {
            return Err(IngestError::Tls(
                "Velociraptor RW mTLS credentials must be non-empty".to_owned(),
            ));
        }
        Ok(tonic_client_mtls_config(
            cert,
            key,
            &self.ca_pem,
            &self.domain_name,
        ))
    }

    /// Constructs a `tonic::transport::Endpoint` configured for RO mTLS.
    pub fn ro_endpoint(&self) -> Result<Endpoint, IngestError> {
        self.build_endpoint(self.ro_client_tls()?)
    }

    /// Constructs a `tonic::transport::Endpoint` configured for RW mTLS.
    pub fn rw_endpoint(&self) -> Result<Endpoint, IngestError> {
        self.build_endpoint(self.rw_client_tls()?)
    }

    fn build_endpoint(&self, tls: ClientTlsConfig) -> Result<Endpoint, IngestError> {
        self.validate()?;
        Endpoint::from_shared(self.endpoint.clone())
            .map_err(|e| IngestError::Validation {
                field: "endpoint".to_owned(),
                reason: e.to_string(),
            })?
            .tls_config(tls)
            .map_err(|e| IngestError::Tls(e.to_string()))
    }
}

/// Wire-isolated `TelemetrySource` adapter consuming VQL event streams from Velociraptor `:8001`.
pub struct VelociraptorSource {
    config: VelociraptorConfig,
    ro_channel: Mutex<Option<Channel>>,
    buffer: Mutex<VecDeque<EventEnvelope>>,
    healthy: AtomicBool,
    polling_bg: AtomicBool,
    stop_signal: AtomicBool,
    stop_notify: Notify,
    cursor_store: Option<Arc<CursorDedupStore>>,
    rate_limiter: Option<Arc<SourceRateLimiter>>,
    priority_bus: Option<Arc<PriorityEventBus>>,
    dispatcher: Option<Arc<IngestDispatcher>>,
    vault: Option<Arc<dyn ArtifactVault>>,
}

impl VelociraptorSource {
    /// Creates a new disconnected `VelociraptorSource`.
    pub fn new(config: VelociraptorConfig) -> Self {
        Self {
            config,
            ro_channel: Mutex::new(None),
            buffer: Mutex::new(VecDeque::new()),
            healthy: AtomicBool::new(false),
            polling_bg: AtomicBool::new(false),
            stop_signal: AtomicBool::new(false),
            stop_notify: Notify::new(),
            cursor_store: None,
            rate_limiter: None,
            priority_bus: None,
            dispatcher: None,
            vault: None,
        }
    }

    /// Attaches a durable `CursorDedupStore` for VQL stream offsets and row dedup.
    pub fn with_cursor_store(mut self, store: Arc<CursorDedupStore>) -> Self {
        self.cursor_store = Some(store);
        self
    }

    /// Attaches a per-source `SourceRateLimiter` (`P0` alerts never shed).
    pub fn with_rate_limiter(mut self, limiter: Arc<SourceRateLimiter>) -> Self {
        self.rate_limiter = Some(limiter);
        self
    }

    /// Attaches a `PriorityEventBus` for normalized event forwarding.
    pub fn with_priority_bus(mut self, bus: Arc<PriorityEventBus>) -> Self {
        self.priority_bus = Some(bus);
        self
    }

    /// Attaches an `IngestDispatcher` forwarding normalized envelopes to `EventBus`.
    pub fn with_dispatcher(mut self, dispatcher: Arc<IngestDispatcher>) -> Self {
        self.dispatcher = Some(dispatcher);
        self
    }

    /// Attaches an `ArtifactVault` for raw VQL row persistence when no `IngestDispatcher` is set.
    pub fn with_vault(mut self, vault: Arc<dyn ArtifactVault>) -> Self {
        self.vault = Some(vault);
        self
    }

    /// Returns the source configuration.
    pub fn config(&self) -> &VelociraptorConfig {
        &self.config
    }

    /// Decodes a protobuf `VqlResponse` message size against `max_frame_bytes`.
    pub fn validate_response_frame(
        &self,
        response: &proto::VqlResponse,
    ) -> Result<(), IngestError> {
        let len = prost::Message::encoded_len(response);
        check_frame_bytes(len, self.config.max_frame_bytes)
    }

    /// Returns attached cursor store if configured.
    pub fn cursor_store(&self) -> Option<&Arc<CursorDedupStore>> {
        self.cursor_store.as_ref()
    }

    /// Connects the RO mTLS gRPC channel and verifies readiness with `ListClients`.
    pub async fn connect(&self) -> Result<(), IngestError> {
        let channel = self
            .config
            .ro_endpoint()?
            .connect()
            .await
            .map_err(|e| IngestError::Core(CoreError::BackendUnavailable(e.to_string())))?;

        let mut client = proto::api_client::ApiClient::new(channel.clone())
            .max_decoding_message_size(self.config.max_frame_bytes);
        client
            .list_clients(proto::ListClientsRequest {
                search: String::new(),
                offset: 0,
                count: 1,
                org_id: self.config.tenant_scope.clone(),
            })
            .await
            .map_err(|status| status_to_ingest_err("list_clients", status))?;

        *self.ro_channel.lock().await = Some(channel);
        self.healthy.store(true, Ordering::Release);
        Ok(())
    }

    /// Issues one `API::Query` over RO mTLS, normalizes rows, updates `CursorDedupStore`,
    /// forwards via `IngestDispatcher` (if set), and returns accepted envelopes.
    pub async fn poll_once(&self) -> Result<Vec<EventEnvelope>, IngestError> {
        let channel = self.ro_channel.lock().await.clone().ok_or_else(|| {
            IngestError::Core(CoreError::BackendUnavailable(
                "Velociraptor gRPC mTLS stream is not connected".to_owned(),
            ))
        })?;

        let cursor_key = format!("velociraptor:{}", self.config.source_instance);
        let mut env_args = Vec::new();
        if let Some(store) = &self.cursor_store
            && let Some(cursor) = store.get_cursor(&cursor_key)?
        {
            env_args.push(proto::VqlEnv {
                key: "IKSHAKA_CURSOR".to_owned(),
                value: cursor.to_string(),
            });
        }

        let mut client = proto::api_client::ApiClient::new(channel)
            .max_decoding_message_size(self.config.max_frame_bytes);
        let args = proto::VqlCollectorArgs {
            env: env_args,
            query: vec![proto::VqlRequest {
                name: "ikshaka_ingest".to_owned(),
                vql: self.config.poll_vql.clone(),
            }],
            max_row: 1_000,
            max_wait: 5,
            ops_per_second: 0.0,
            org_id: self.config.tenant_scope.clone(),
        };

        let mut stream = match client.query(args).await {
            Ok(resp) => resp.into_inner(),
            Err(status) => {
                if is_transport_failure(&status) {
                    self.healthy.store(false, Ordering::Release);
                }
                return Err(status_to_ingest_err("query", status));
            }
        };

        let mut accepted = Vec::new();
        let mut max_cursor: Option<u64> = None;

        while let Some(frame) = match stream.message().await {
            Ok(frame) => frame,
            Err(status) => {
                if is_transport_failure(&status) {
                    self.healthy.store(false, Ordering::Release);
                }
                return Err(status_to_ingest_err("query stream", status));
            }
        } {
            self.validate_response_frame(&frame)?;
            let ingest_ts = Utc::now();
            let parsed_rows = parse_vql_response_rows(&self.config, &frame, ingest_ts)?;

            for row in parsed_rows {
                if let Some(cursor_val) = row.cursor {
                    max_cursor = Some(max_cursor.map_or(cursor_val, |prev| prev.max(cursor_val)));
                }

                if let Some(store) = &self.cursor_store {
                    let dedup_key = format!(
                        "velo:{}:{}",
                        self.config.source_instance,
                        sha256_hex(&row.raw_bytes)
                    );
                    if !store.record_if_new(&dedup_key)? {
                        continue;
                    }
                }

                let priority = severity_to_bus_priority(row.input.severity);
                if let Some(limiter) = &self.rate_limiter
                    && matches!(
                        limiter.admit_with_priority(&self.config.source_instance, priority, 1),
                        RateDecision::Throttled { .. }
                    )
                {
                    continue;
                }

                let envelope = if let Some(dispatcher) = &self.dispatcher {
                    dispatcher.dispatch(row.input, Some(&row.raw_bytes)).await?
                } else {
                    let mut input = row.input;
                    if let Some(vault) = &self.vault
                        && input.raw_ref.is_none()
                    {
                        let artifact_id = vault.store(&row.raw_bytes, priority).await?;
                        input.raw_ref = Some(artifact_id);
                    }
                    let env = normalize_event(input)?;
                    if let Some(bus) = &self.priority_bus {
                        let msg =
                            BusMessage::new(priority, BusPayload::Event(Box::new(env.clone())));
                        bus.publish(msg).await?;
                    }
                    env
                };
                accepted.push(envelope);
            }
        }

        if let (Some(store), Some(next_cursor)) = (&self.cursor_store, max_cursor) {
            let prev = store.get_cursor(&cursor_key)?.unwrap_or(0);
            if next_cursor > prev {
                store.advance_cursor(&cursor_key, next_cursor)?;
            }
        }

        if !accepted.is_empty() {
            let mut guard = self.buffer.lock().await;
            for env in &accepted {
                if guard.len() >= DEFAULT_BUFFER_CAPACITY {
                    let _ = guard.pop_front();
                }
                guard.push_back(env.clone());
            }
        }

        Ok(accepted)
    }

    /// Starts a background RO polling task with exponential backoff on disconnects.
    pub fn start_polling(self: &Arc<Self>, poll_interval: Duration) -> JoinHandle<()> {
        let src = Arc::clone(self);
        src.stop_signal.store(false, Ordering::Release);
        src.polling_bg.store(true, Ordering::Release);

        tokio::spawn(async move {
            let mut backoff = Duration::from_millis(100);
            let max_backoff = Duration::from_secs(10);

            while !src.stop_signal.load(Ordering::Acquire) {
                if !src.healthy.load(Ordering::Acquire) {
                    if src.connect().await.is_ok() {
                        backoff = Duration::from_millis(100);
                    } else {
                        tokio::select! {
                            _ = tokio::time::sleep(backoff) => {}
                            _ = src.stop_notify.notified() => break,
                        }
                        backoff = (backoff * 2).min(max_backoff);
                        continue;
                    }
                }

                if let Err(err) = src.poll_once().await {
                    tracing::warn!(error = %err, "Velociraptor poll failed; entering backoff");
                    src.healthy.store(false, Ordering::Release);
                }

                tokio::select! {
                    _ = tokio::time::sleep(poll_interval) => {}
                    _ = src.stop_notify.notified() => break,
                }
            }
            src.polling_bg.store(false, Ordering::Release);
        })
    }

    /// Signals any background polling loop started by [`Self::start_polling`] to stop.
    pub fn stop(&self) {
        self.stop_signal.store(true, Ordering::Release);
        self.stop_notify.notify_waiters();
        self.healthy.store(false, Ordering::Release);
    }
}

impl TelemetrySource for VelociraptorSource {
    fn source_kind(&self) -> SourceKind {
        SourceKind::Velociraptor
    }

    fn source_instance(&self) -> &str {
        &self.config.source_instance
    }

    fn poll_batch(
        &self,
        max_events: usize,
    ) -> BoxFuture<'_, Result<Vec<EventEnvelope>, CoreError>> {
        Box::pin(async move {
            if !self.healthy.load(Ordering::Acquire) {
                return Err(CoreError::BackendUnavailable(
                    "Velociraptor gRPC mTLS stream is not connected".to_owned(),
                ));
            }
            let should_poll_now = {
                let guard = self.buffer.lock().await;
                guard.is_empty() && !self.polling_bg.load(Ordering::Acquire)
            };
            if should_poll_now {
                self.poll_once().await.map_err(CoreError::from)?;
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

/// Alias kept for Wave 1 API compatibility with [`VelociraptorContainmentActuator`].
pub type VelociraptorActuator = VelociraptorContainmentActuator;

#[derive(Default)]
struct ActuatorPolicyGuards {
    kill_switch: Option<Arc<AtomicKillSwitch>>,
    approval_gate: Option<Arc<PolicyApprovalGate>>,
    protected_assets: Option<ProtectedAssets>,
    expected_session_id: Option<String>,
    applied_once_tickets: Mutex<HashSet<Uuid>>,
}

impl ActuatorPolicyGuards {
    fn check_pre_action(&self, target: &str) -> Result<(), CoreError> {
        if let Some(ks) = &self.kill_switch
            && ks.is_tripped()
        {
            return Err(CoreError::KillSwitchActive);
        }
        if target.trim().is_empty() {
            return Err(CoreError::Validation {
                field: "target".to_owned(),
                reason: "containment target must not be empty".to_owned(),
            });
        }
        if let Some(protected) = &self.protected_assets
            && protected.is_protected(target)
        {
            return Err(CoreError::PolicyViolation {
                rule: "protected_assets.deny".to_owned(),
                reason: format!("target `{target}` belongs to ProtectedAssets"),
            });
        }
        Ok(())
    }

    async fn validate_apply(
        &self,
        intent: &ContainmentIntent,
        ticket: Option<&ApprovalTicket>,
        missing_ticket_reason: &str,
    ) -> Result<ApprovalTicket, CoreError> {
        self.check_pre_action(&intent.target)?;
        let Some(ticket) = ticket else {
            return Err(CoreError::ApprovalDenied {
                reason: missing_ticket_reason.to_owned(),
            });
        };
        if intent.rollback_token.trim().is_empty() {
            return Err(CoreError::Validation {
                field: "rollback_token".to_owned(),
                reason: "rollback_token is mandatory before applying containment".to_owned(),
            });
        }
        if let Some(expected_id) = intent.ticket_id
            && expected_id != ticket.ticket_id
        {
            return Err(CoreError::TicketMismatch {
                reason: "ContainmentIntent ticket_id does not match ApprovalTicket".to_owned(),
            });
        }
        if ticket.revoked {
            return Err(CoreError::ApprovalDenied {
                reason: "approval ticket has been revoked".to_owned(),
            });
        }
        let now = Utc::now();
        if now > ticket.expiry_utc {
            return Err(CoreError::ApprovalExpired);
        }
        ticket.verify_integrity()?;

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
        if ticket.session_id.trim().is_empty() {
            return Err(CoreError::TicketMismatch {
                reason: "ApprovalTicket session_id must not be empty".to_owned(),
            });
        }
        if let Some(expected_sess) = &self.expected_session_id
            && ticket.session_id != *expected_sess
        {
            return Err(CoreError::TicketMismatch {
                reason: "session_id mismatch".to_owned(),
            });
        }

        let matched_args = match_canonical_arguments(intent, &ticket.canonical_arguments_digest)?;

        if matches!(ticket.scope, ApprovalScope::AllowOnce) {
            let applied = self.applied_once_tickets.lock().await;
            if applied.contains(&ticket.ticket_id) {
                return Err(CoreError::ApprovalDenied {
                    reason: "AllowOnce approval ticket has already been consumed".to_owned(),
                });
            }
        }

        if let Some(gate) = &self.approval_gate {
            gate.sync_kill_switch()?;
            let active_profile = gate.active_profile();
            let mut synthetic_req = ApprovalRequest::new(
                &intent.operation_kind,
                matched_args,
                &intent.target,
                &ticket.session_id,
                BlastRadiusTier::LowReversible,
                &intent.rollback_token,
                active_profile,
                ticket.issued_at,
                ticket.expiry_utc,
            )?;
            synthetic_req.request_id = ticket.request_id;
            match gate.verify_ticket(&synthetic_req, ticket).await {
                Ok(()) => {}
                Err(CoreError::ApprovalDenied { reason })
                    if reason == "AllowOnce approval ticket has already been consumed" =>
                {
                    // `ContainmentCoordinator` consumes `AllowOnce` immediately before calling `apply`;
                    // `applied_once_tickets` still blocks any replay directly on this actuator.
                }
                Err(err) => return Err(err),
            }
        }

        if matches!(ticket.scope, ApprovalScope::AllowOnce) {
            self.applied_once_tickets
                .lock()
                .await
                .insert(ticket.ticket_id);
        }

        Ok(ticket.clone())
    }
}

/// Policy-gated `ContainmentActuator` executing `CreateHunt` / `CancelHunt` over RW mTLS `:8001`
/// and `dry_run_healthcheck` over RO mTLS `:8001`.
pub struct VelociraptorContainmentActuator {
    config: VelociraptorConfig,
    connected: AtomicBool,
    ro_channel: Mutex<Option<Channel>>,
    rw_channel: Mutex<Option<Channel>>,
    active_hunts: Mutex<HashMap<Uuid, String>>,
    guards: ActuatorPolicyGuards,
}

impl VelociraptorContainmentActuator {
    /// Creates a new disconnected `VelociraptorContainmentActuator`.
    pub fn new(config: VelociraptorConfig) -> Self {
        Self {
            config,
            connected: AtomicBool::new(false),
            ro_channel: Mutex::new(None),
            rw_channel: Mutex::new(None),
            active_hunts: Mutex::new(HashMap::new()),
            guards: ActuatorPolicyGuards::default(),
        }
    }

    /// Attaches an `AtomicKillSwitch` checked prior to containment execution.
    pub fn with_kill_switch(mut self, kill_switch: Arc<AtomicKillSwitch>) -> Self {
        self.guards.kill_switch = Some(kill_switch);
        self
    }

    /// Attaches a `PolicyApprovalGate` for ticket revocation and KillSwitch synchronization.
    pub fn with_approval_gate(mut self, gate: Arc<PolicyApprovalGate>) -> Self {
        self.guards.approval_gate = Some(gate);
        self
    }

    /// Attaches a `ProtectedAssets` registry blocking protected targets fail-closed.
    pub fn with_protected_assets(mut self, protected: ProtectedAssets) -> Self {
        self.guards.protected_assets = Some(protected);
        self
    }

    /// Binds this actuator instance to an expected `session_id`.
    pub fn with_session_id(mut self, session_id: impl Into<String>) -> Self {
        self.guards.expected_session_id = Some(session_id.into());
        self
    }

    /// Returns the actuator configuration.
    pub fn config(&self) -> &VelociraptorConfig {
        &self.config
    }

    /// Canonical `ApprovalRequest.canonical_arguments` representation for a `ContainmentIntent`.
    pub fn canonical_arguments_for_intent(intent: &ContainmentIntent) -> Value {
        let mut root = Map::new();
        root.insert("target".to_owned(), Value::String(intent.target.clone()));
        if let Some(ttl) = intent.ttl_secs {
            root.insert("ttl_secs".to_owned(), Value::from(ttl));
        }
        let params: Map<String, Value> = intent
            .parameters
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect();
        root.insert("parameters".to_owned(), Value::Object(params));
        Value::Object(root)
    }

    /// Connects both RO (healthcheck) and RW (hunt containment) mTLS gRPC channels.
    pub async fn connect(&self) -> Result<(), IngestError> {
        let ro_chan = self
            .config
            .ro_endpoint()?
            .connect()
            .await
            .map_err(|e| IngestError::Core(CoreError::BackendUnavailable(e.to_string())))?;
        let rw_chan = self
            .config
            .rw_endpoint()?
            .connect()
            .await
            .map_err(|e| IngestError::Core(CoreError::BackendUnavailable(e.to_string())))?;

        *self.ro_channel.lock().await = Some(ro_chan);
        *self.rw_channel.lock().await = Some(rw_chan);
        self.connected.store(true, Ordering::Release);
        Ok(())
    }

    async fn channels(&self) -> Result<(Channel, Channel), CoreError> {
        if !self.connected.load(Ordering::Acquire) {
            return Err(CoreError::BackendUnavailable(
                "Velociraptor RW mTLS actuator is not connected".to_owned(),
            ));
        }
        let ro = self.ro_channel.lock().await.clone();
        let rw = self.rw_channel.lock().await.clone();
        match (ro, rw) {
            (Some(ro_c), Some(rw_c)) => Ok((ro_c, rw_c)),
            _ => Err(CoreError::BackendUnavailable(
                "Velociraptor gRPC channels are not initialized".to_owned(),
            )),
        }
    }
}

impl ContainmentActuator for VelociraptorContainmentActuator {
    fn actuator_kind(&self) -> ActuatorKind {
        ActuatorKind::VelociraptorHunt
    }

    fn dry_run_healthcheck<'a>(
        &'a self,
        intent: &'a ContainmentIntent,
    ) -> BoxFuture<'a, Result<ContainmentReceipt, CoreError>> {
        Box::pin(async move {
            self.guards.check_pre_action(&intent.target)?;
            let (ro_chan, _) = self.channels().await?;
            let mut client = proto::api_client::ApiClient::new(ro_chan)
                .max_decoding_message_size(self.config.max_frame_bytes);

            let detail = if let Some(hunt_id) = intent.parameters.get("hunt_id") {
                match client
                    .get_hunt(proto::GetHuntRequest {
                        hunt_id: hunt_id.clone(),
                        org_id: self.config.tenant_scope.clone(),
                    })
                    .await
                {
                    Ok(resp) => {
                        let state = resp
                            .into_inner()
                            .hunt
                            .map_or_else(|| "UNKNOWN".to_owned(), |h| h.state);
                        format!("RO GetHunt ok (hunt_id={hunt_id}, state={state})")
                    }
                    Err(status) if status.code() == Code::NotFound => {
                        format!("RO GetHunt reachable (hunt_id={hunt_id} not_found)")
                    }
                    Err(status) => {
                        return Err(CoreError::from(status_to_ingest_err("get_hunt", status)));
                    }
                }
            } else {
                let mut stream = client
                    .query(proto::VqlCollectorArgs {
                        env: Vec::new(),
                        query: vec![proto::VqlRequest {
                            name: "ikshaka_healthcheck".to_owned(),
                            vql: "SELECT * FROM info()".to_owned(),
                        }],
                        max_row: 1,
                        max_wait: 5,
                        ops_per_second: 0.0,
                        org_id: self.config.tenant_scope.clone(),
                    })
                    .await
                    .map_err(|s| CoreError::from(status_to_ingest_err("dry_run query", s)))?
                    .into_inner();
                let _ = stream
                    .message()
                    .await
                    .map_err(|s| CoreError::from(status_to_ingest_err("dry_run stream", s)))?;
                "RO VQL healthcheck query succeeded".to_owned()
            };

            Ok(ContainmentReceipt {
                intent_id: intent.intent_id,
                actuator_kind: ActuatorKind::VelociraptorHunt,
                target: intent.target.clone(),
                outcome: ContainmentOutcome::DryRunPassed,
                rollback_token: intent.rollback_token.clone(),
                executed_at: Utc::now(),
                detail,
            })
        })
    }

    fn apply<'a>(
        &'a self,
        intent: &'a ContainmentIntent,
        ticket: Option<&'a ApprovalTicket>,
    ) -> BoxFuture<'a, Result<ContainmentReceipt, CoreError>> {
        Box::pin(async move {
            let _validated_ticket = self
                .guards
                .validate_apply(
                    intent,
                    ticket,
                    "Velociraptor RW hunt requires an ApprovalTicket",
                )
                .await?;
            let (_, rw_chan) = self.channels().await?;
            let mut client = proto::api_client::ApiClient::new(rw_chan)
                .max_decoding_message_size(self.config.max_frame_bytes);

            let artifacts = intent
                .parameters
                .get("artifacts")
                .or_else(|| intent.parameters.get("artifact"))
                .map(|raw| {
                    raw.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| vec![intent.operation_kind.clone()]);

            let condition_vql = intent
                .parameters
                .get("condition_vql")
                .cloned()
                .unwrap_or_else(|| format!("SELECT * FROM clients(client_id='{}')", intent.target));
            let client_limit = intent
                .parameters
                .get("client_limit")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(1);
            let ops_per_second = intent
                .parameters
                .get("ops_per_second")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(10);

            let mut params: HashMap<String, String> = intent
                .parameters
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            params.insert("target".to_owned(), intent.target.clone());
            params.insert("rollback_token".to_owned(), intent.rollback_token.clone());

            let resp = client
                .create_hunt(proto::CreateHuntRequest {
                    description: format!("ikshaka:{}:{}", intent.operation_kind, intent.target),
                    artifacts,
                    condition_vql,
                    expires_secs: intent.ttl_secs.unwrap_or(900),
                    client_limit,
                    ops_per_second,
                    org_id: self.config.tenant_scope.clone(),
                    parameters: params,
                })
                .await
                .map_err(|s| CoreError::from(status_to_ingest_err("create_hunt", s)))?
                .into_inner();

            let hunt_id = resp.hunt_id;
            self.active_hunts
                .lock()
                .await
                .insert(intent.intent_id, hunt_id.clone());

            Ok(ContainmentReceipt {
                intent_id: intent.intent_id,
                actuator_kind: ActuatorKind::VelociraptorHunt,
                target: intent.target.clone(),
                outcome: ContainmentOutcome::Applied,
                rollback_token: intent.rollback_token.clone(),
                executed_at: Utc::now(),
                detail: format!("hunt_id={hunt_id}; target={}", intent.target),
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
                    reason: "cannot rollback without rollback_token".to_owned(),
                });
            }
            let (_, rw_chan) = self.channels().await?;
            let mut client = proto::api_client::ApiClient::new(rw_chan)
                .max_decoding_message_size(self.config.max_frame_bytes);

            let recorded_hunt = self.active_hunts.lock().await.remove(&receipt.intent_id);
            let explicit_hunt = extract_hunt_id(receipt).map(str::to_owned);
            let hunt_id = explicit_hunt
                .clone()
                .or(recorded_hunt.clone())
                .unwrap_or_else(|| receipt.rollback_token.clone());

            match client
                .cancel_hunt(proto::CancelHuntRequest {
                    hunt_id: hunt_id.clone(),
                    reason: format!("ikshaka rollback ({})", receipt.rollback_token),
                    org_id: self.config.tenant_scope.clone(),
                })
                .await
            {
                Ok(resp) => {
                    let inner = resp.into_inner();
                    Ok(ContainmentReceipt {
                        intent_id: receipt.intent_id,
                        actuator_kind: ActuatorKind::VelociraptorHunt,
                        target: receipt.target.clone(),
                        outcome: ContainmentOutcome::RolledBack,
                        rollback_token: receipt.rollback_token.clone(),
                        executed_at: Utc::now(),
                        detail: format!("hunt_id={hunt_id}; state={}", inner.state),
                    })
                }
                Err(status)
                    if status.code() == Code::NotFound
                        && receipt.outcome == ContainmentOutcome::AbortedByKillSwitch
                        && explicit_hunt.is_none()
                        && recorded_hunt.is_none() =>
                {
                    Ok(ContainmentReceipt {
                        intent_id: receipt.intent_id,
                        actuator_kind: ActuatorKind::VelociraptorHunt,
                        target: receipt.target.clone(),
                        outcome: ContainmentOutcome::RolledBack,
                        rollback_token: receipt.rollback_token.clone(),
                        executed_at: Utc::now(),
                        detail: "aborted before CreateHunt completed; zero active hunt to cancel"
                            .to_owned(),
                    })
                }
                Err(status) => Err(CoreError::from(status_to_ingest_err("cancel_hunt", status))),
            }
        })
    }
}

/// Configuration for [`SignedWebhookContainmentActuator`] over `tokio-rustls` mTLS + HMAC-SHA256.
#[derive(Clone)]
pub struct SignedWebhookConfig {
    pub endpoint: String,
    pub domain_name: String,
    pub healthcheck_path: String,
    pub apply_path: String,
    pub rollback_path: String,
    pub ca_pem: Vec<u8>,
    pub client_cert_pem: Vec<u8>,
    pub client_key_pem: Vec<u8>,
    pub hmac_secret: Zeroizing<Vec<u8>>,
    pub timeout: Duration,
}

impl std::fmt::Debug for SignedWebhookConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedWebhookConfig")
            .field("endpoint", &self.endpoint)
            .field("domain_name", &self.domain_name)
            .field("healthcheck_path", &self.healthcheck_path)
            .field("apply_path", &self.apply_path)
            .field("rollback_path", &self.rollback_path)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl SignedWebhookConfig {
    /// Validates HTTPS mTLS endpoint, paths, credentials, and non-empty HMAC key.
    pub fn validate(&self) -> Result<(String, u16, String), IngestError> {
        let parsed = url::Url::parse(&self.endpoint).map_err(|e| IngestError::Validation {
            field: "endpoint".to_owned(),
            reason: format!("invalid URL: {e}"),
        })?;
        if parsed.scheme() != "https" {
            return Err(IngestError::Validation {
                field: "endpoint".to_owned(),
                reason: "signed webhook actuator requires https:// mTLS".to_owned(),
            });
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| IngestError::Validation {
                field: "endpoint".to_owned(),
                reason: "URL must include host".to_owned(),
            })?
            .to_owned();
        let port = parsed.port_or_known_default().unwrap_or(443);
        let base_path = parsed.path().trim_end_matches('/').to_owned();

        if self.domain_name.trim().is_empty() {
            return Err(IngestError::Validation {
                field: "domain_name".to_owned(),
                reason: "must not be empty".to_owned(),
            });
        }
        if self.hmac_secret.is_empty() {
            return Err(IngestError::Validation {
                field: "hmac_secret".to_owned(),
                reason: "must not be empty".to_owned(),
            });
        }
        if self.timeout.is_zero() {
            return Err(IngestError::Validation {
                field: "timeout".to_owned(),
                reason: "must be positive".to_owned(),
            });
        }
        for (field, p) in [
            ("healthcheck_path", &self.healthcheck_path),
            ("apply_path", &self.apply_path),
            ("rollback_path", &self.rollback_path),
        ] {
            if !p.starts_with('/') {
                return Err(IngestError::Validation {
                    field: field.to_owned(),
                    reason: "webhook path must start with `/`".to_owned(),
                });
            }
        }
        Ok((host, port, base_path))
    }
}

/// Pluggable external `ContainmentActuator` invoking HMAC-SHA256 signed `tokio-rustls` mTLS webhooks.
pub struct SignedWebhookContainmentActuator {
    config: SignedWebhookConfig,
    host: String,
    port: u16,
    base_path: String,
    tls_connector: TlsConnector,
    guards: ActuatorPolicyGuards,
}

impl SignedWebhookContainmentActuator {
    /// Validates `config` and constructs a `tokio-rustls` mTLS webhook actuator.
    pub fn new(config: SignedWebhookConfig) -> Result<Self, IngestError> {
        let (host, port, base_path) = config.validate()?;
        let client_cfg = build_mtls_client_config(
            &config.client_cert_pem,
            &config.client_key_pem,
            &config.ca_pem,
        )?;
        let tls_connector = build_tls_connector(client_cfg);
        Ok(Self {
            config,
            host,
            port,
            base_path,
            tls_connector,
            guards: ActuatorPolicyGuards::default(),
        })
    }

    /// Attaches an `AtomicKillSwitch` checked prior to webhook execution.
    pub fn with_kill_switch(mut self, kill_switch: Arc<AtomicKillSwitch>) -> Self {
        self.guards.kill_switch = Some(kill_switch);
        self
    }

    /// Attaches a `PolicyApprovalGate` for ticket revocation and KillSwitch checks.
    pub fn with_approval_gate(mut self, gate: Arc<PolicyApprovalGate>) -> Self {
        self.guards.approval_gate = Some(gate);
        self
    }

    /// Attaches a `ProtectedAssets` registry blocking protected targets fail-closed.
    pub fn with_protected_assets(mut self, protected: ProtectedAssets) -> Self {
        self.guards.protected_assets = Some(protected);
        self
    }

    /// Binds this actuator instance to an expected `session_id`.
    pub fn with_session_id(mut self, session_id: impl Into<String>) -> Self {
        self.guards.expected_session_id = Some(session_id.into());
        self
    }

    async fn post_signed_json(
        &self,
        route_path: &str,
        intent_id: Uuid,
        payload: &Value,
    ) -> Result<(u16, String), CoreError> {
        let body = serde_json::to_vec(payload)?;
        let sig = sign_hmac_sha256_header(&self.config.hmac_secret, &body)?;
        let full_path = if self.base_path.is_empty() {
            route_path.to_owned()
        } else {
            format!("{}{}", self.base_path, route_path)
        };
        let host_hdr = if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        };

        let server_name = ServerName::try_from(self.config.domain_name.clone())
            .map_err(|e| CoreError::Transport(format!("invalid TLS domain_name: {e}")))?;
        let addr = format!("{}:{}", self.host, self.port);

        tokio::time::timeout(self.config.timeout, async {
            let tcp = TcpStream::connect(&addr)
                .await
                .map_err(|e| CoreError::BackendUnavailable(format!("webhook connect: {e}")))?;
            let mut tls = self
                .tls_connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| CoreError::Transport(format!("webhook mTLS handshake: {e}")))?;

            let req = format!(
                "POST {full_path} HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Ikshaka-Signature: {sig}\r\nX-Ikshaka-Intent-Id: {intent_id}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            tls.write_all(req.as_bytes())
                .await
                .map_err(|e| CoreError::Transport(format!("webhook write header: {e}")))?;
            tls.write_all(&body)
                .await
                .map_err(|e| CoreError::Transport(format!("webhook write body: {e}")))?;
            tls.flush()
                .await
                .map_err(|e| CoreError::Transport(format!("webhook flush: {e}")))?;

            read_http_response(&mut tls).await
        })
        .await
        .map_err(|_| CoreError::BackendUnavailable("signed webhook request timed out".to_owned()))?
    }
}

impl ContainmentActuator for SignedWebhookContainmentActuator {
    fn actuator_kind(&self) -> ActuatorKind {
        ActuatorKind::ExternalWebhook
    }

    fn dry_run_healthcheck<'a>(
        &'a self,
        intent: &'a ContainmentIntent,
    ) -> BoxFuture<'a, Result<ContainmentReceipt, CoreError>> {
        Box::pin(async move {
            self.guards.check_pre_action(&intent.target)?;
            let payload = serde_json::json!({
                "action": "dry_run_healthcheck",
                "intent_id": intent.intent_id,
                "operation_kind": intent.operation_kind,
                "target": intent.target,
                "ttl_secs": intent.ttl_secs,
                "parameters": intent.parameters,
            });
            let (status, resp_body) = self
                .post_signed_json(&self.config.healthcheck_path, intent.intent_id, &payload)
                .await?;
            let outcome = if (200..300).contains(&status) {
                ContainmentOutcome::DryRunPassed
            } else {
                ContainmentOutcome::DryRunFailed
            };
            Ok(ContainmentReceipt {
                intent_id: intent.intent_id,
                actuator_kind: ActuatorKind::ExternalWebhook,
                target: intent.target.clone(),
                outcome,
                rollback_token: intent.rollback_token.clone(),
                executed_at: Utc::now(),
                detail: format!("webhook status={status} body={resp_body}"),
            })
        })
    }

    fn apply<'a>(
        &'a self,
        intent: &'a ContainmentIntent,
        ticket: Option<&'a ApprovalTicket>,
    ) -> BoxFuture<'a, Result<ContainmentReceipt, CoreError>> {
        Box::pin(async move {
            let valid_ticket = self
                .guards
                .validate_apply(
                    intent,
                    ticket,
                    "signed webhook containment requires an ApprovalTicket",
                )
                .await?;
            let payload = serde_json::json!({
                "action": "apply",
                "intent_id": intent.intent_id,
                "operation_kind": intent.operation_kind,
                "target": intent.target,
                "ttl_secs": intent.ttl_secs,
                "rollback_token": intent.rollback_token,
                "ticket_id": valid_ticket.ticket_id,
                "parameters": intent.parameters,
            });
            let (status, resp_body) = self
                .post_signed_json(&self.config.apply_path, intent.intent_id, &payload)
                .await?;
            if !(200..300).contains(&status) {
                return Err(CoreError::Transport(format!(
                    "signed webhook apply returned HTTP {status}: {resp_body}"
                )));
            }
            Ok(ContainmentReceipt {
                intent_id: intent.intent_id,
                actuator_kind: ActuatorKind::ExternalWebhook,
                target: intent.target.clone(),
                outcome: ContainmentOutcome::Applied,
                rollback_token: intent.rollback_token.clone(),
                executed_at: Utc::now(),
                detail: format!("webhook applied status={status} body={resp_body}"),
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
                    reason: "cannot rollback without rollback_token".to_owned(),
                });
            }
            let payload = serde_json::json!({
                "action": "rollback",
                "intent_id": receipt.intent_id,
                "target": receipt.target,
                "rollback_token": receipt.rollback_token,
                "detail": receipt.detail,
            });
            let (status, resp_body) = self
                .post_signed_json(&self.config.rollback_path, receipt.intent_id, &payload)
                .await?;
            if !(200..300).contains(&status) {
                return Err(CoreError::Transport(format!(
                    "signed webhook rollback returned HTTP {status}: {resp_body}"
                )));
            }
            Ok(ContainmentReceipt {
                intent_id: receipt.intent_id,
                actuator_kind: ActuatorKind::ExternalWebhook,
                target: receipt.target.clone(),
                outcome: ContainmentOutcome::RolledBack,
                rollback_token: receipt.rollback_token.clone(),
                executed_at: Utc::now(),
                detail: format!("webhook rolled back status={status} body={resp_body}"),
            })
        })
    }
}

fn sign_hmac_sha256_header(secret: &[u8], body: &[u8]) -> Result<String, CoreError> {
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| CoreError::Internal(format!("invalid HMAC key: {e}")))?;
    mac.update(body);
    let digest = mac.finalize().into_bytes();
    let mut hex = String::with_capacity(7 + digest.len() * 2);
    hex.push_str("sha256=");
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

async fn read_http_response<R: tokio::io::AsyncRead + Unpin>(
    stream: &mut R,
) -> Result<(u16, String), CoreError> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| CoreError::Transport(format!("webhook read response: {e}")))?;
        if n == 0 {
            return parse_http_response(&buf);
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 64 * 1024 {
            return Err(CoreError::Transport(
                "HTTP response headers exceeded 64 KiB".to_owned(),
            ));
        }
    };

    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| CoreError::Transport("non-UTF8 HTTP response header".to_owned()))?;
    let content_len = head.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| v.trim().parse::<usize>().ok())
            .flatten()
    });

    if let Some(len) = content_len {
        let target_len = header_end + 4 + len;
        while buf.len() < target_len {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| CoreError::Transport(format!("webhook read body: {e}")))?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
    } else {
        stream
            .read_to_end(&mut buf)
            .await
            .map_err(|e| CoreError::Transport(format!("webhook read body: {e}")))?;
    }

    parse_http_response(&buf)
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, String), CoreError> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| CoreError::Transport("malformed HTTP response header".to_owned()))?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| CoreError::Transport("non-UTF8 HTTP response header".to_owned()))?;
    let status_line = head
        .lines()
        .next()
        .ok_or_else(|| CoreError::Transport("empty HTTP response".to_owned()))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| CoreError::Transport(format!("invalid HTTP status line: {status_line}")))?;
    let body = String::from_utf8_lossy(&raw[split + 4..]).trim().to_owned();
    Ok((status, body))
}

fn match_canonical_arguments(
    intent: &ContainmentIntent,
    expected_digest: &str,
) -> Result<Value, CoreError> {
    let params_obj: Map<String, Value> = intent
        .parameters
        .iter()
        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
        .collect();

    let mut candidates = Vec::new();
    for include_target in [true, false] {
        for nested_params in [true, false] {
            for target_key in ["target", "ip", "host"] {
                if !include_target && target_key != "target" {
                    continue;
                }
                let mut map = Map::new();
                if include_target {
                    map.insert(target_key.to_owned(), Value::String(intent.target.clone()));
                }
                if let Some(ttl) = intent.ttl_secs {
                    map.insert("ttl_secs".to_owned(), Value::from(ttl));
                }
                if nested_params {
                    map.insert("parameters".to_owned(), Value::Object(params_obj.clone()));
                } else {
                    for (k, v) in &params_obj {
                        map.insert(k.clone(), v.clone());
                    }
                }
                candidates.push(Value::Object(map));
            }
        }
    }

    for candidate in candidates {
        if canonical_json_sha256(&candidate)? == expected_digest {
            return Ok(candidate);
        }
    }

    Err(CoreError::TicketMismatch {
        reason: "canonical_arguments_digest does not match ContainmentIntent parameters".to_owned(),
    })
}

fn status_to_ingest_err(op: &str, status: Status) -> IngestError {
    let msg = format!(
        "Velociraptor {op} failed ({}): {}",
        status.code(),
        status.message()
    );
    match status.code() {
        Code::Unavailable | Code::DeadlineExceeded => {
            IngestError::Core(CoreError::BackendUnavailable(msg))
        }
        Code::PermissionDenied | Code::Unauthenticated => {
            IngestError::Core(CoreError::PolicyViolation {
                rule: "velociraptor.mtls_rbac".to_owned(),
                reason: msg,
            })
        }
        Code::NotFound => IngestError::Core(CoreError::NotFound {
            entity: "velociraptor_resource".to_owned(),
            id: status.message().to_owned(),
        }),
        _ => IngestError::Core(CoreError::Transport(msg)),
    }
}

fn is_transport_failure(status: &Status) -> bool {
    matches!(
        status.code(),
        Code::Unavailable | Code::DeadlineExceeded | Code::Cancelled | Code::Unknown
    )
}

struct ParsedVqlRow {
    input: NormalizationInput,
    raw_bytes: Vec<u8>,
    cursor: Option<u64>,
}

fn parse_vql_response_rows(
    config: &VelociraptorConfig,
    resp: &proto::VqlResponse,
    ingest_ts: DateTime<Utc>,
) -> Result<Vec<ParsedVqlRow>, IngestError> {
    let trimmed = resp.response.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let val: Value = serde_json::from_str(trimmed)
        .map_err(|e| IngestError::Connector(format!("invalid Velociraptor VQL JSON: {e}")))?;

    let rows: Vec<&Map<String, Value>> = match &val {
        Value::Array(items) => items.iter().filter_map(Value::as_object).collect(),
        Value::Object(map) => vec![map],
        _ => {
            return Err(IngestError::Connector(
                "Velociraptor VQL response JSON must be an object or array of objects".to_owned(),
            ));
        }
    };

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let raw_bytes = serde_json::to_vec(row)
            .map_err(|e| IngestError::Connector(format!("serialize VQL row: {e}")))?;
        let cursor = extract_vql_cursor(row, resp);
        let input = normalize_vql_row(config, row, resp.timestamp, ingest_ts);
        out.push(ParsedVqlRow {
            input,
            raw_bytes,
            cursor,
        });
    }
    Ok(out)
}

fn normalize_vql_row(
    config: &VelociraptorConfig,
    row: &Map<String, Value>,
    frame_ts: u64,
    ingest_ts: DateTime<Utc>,
) -> NormalizationInput {
    let source_ts = extract_row_timestamp(row, frame_ts).unwrap_or(ingest_ts);
    let client_id = first_str(row, &["ClientId", "client_id"]);
    let hostname = first_str(row, &["Hostname", "hostname", "Fqdn", "fqdn", "host"]);
    let host_id = hostname.clone().or_else(|| client_id.clone());
    let tenant_scope = first_str(row, &["org_id", "OrgId", "tenant_scope"])
        .unwrap_or_else(|| config.tenant_scope.clone());

    let severity = first_str(row, &["Severity", "severity", "Level", "level"])
        .and_then(|s| parse_severity(&s))
        .unwrap_or(Severity::Info);

    let confidence = first_f64(row, &["Confidence", "confidence"])
        .filter(|v| v.is_finite() && (0.0..=1.0).contains(v))
        .unwrap_or(0.85);

    let process_ctx = extract_vql_process(row);
    let network_tuple = extract_vql_network(row);

    let mut mitre_tactics = Vec::new();
    for key in ["Mitre", "mitre", "mitre_tactics", "Tactics", "Techniques"] {
        if let Some(v) = row.get(key) {
            collect_strings(v, &mut mitre_tactics);
        }
    }

    let mut domains = Vec::new();
    for key in ["Domain", "domain", "QueryName", "query_name"] {
        if let Some(v) = row.get(key) {
            collect_strings(v, &mut domains);
        }
    }

    let mut users = Vec::new();
    for key in ["Username", "username", "User", "user"] {
        if let Some(v) = row.get(key) {
            collect_strings(v, &mut users);
        }
    }

    let mut rule_ids = Vec::new();
    for key in ["Artifact", "artifact", "RuleId", "rule_id", "Detection"] {
        if let Some(v) = row.get(key) {
            collect_strings(v, &mut rule_ids);
        }
    }

    let mut file_hashes = Vec::new();
    for key in ["Sha256", "sha256", "SHA256", "MD5", "SHA1", "Hash"] {
        if let Some(v) = row.get(key) {
            collect_strings(v, &mut file_hashes);
        }
    }

    let mut extra_entities = Vec::new();
    if let (Some(cid), Some(host)) = (&client_id, &host_id)
        && cid != host
    {
        extra_entities.push(EntityRef {
            kind: EntityKind::Host,
            id: cid.clone(),
            label: cid.clone(),
            attributes: BTreeMap::from([("client_id".to_owned(), cid.clone())]),
        });
    }

    NormalizationInput {
        ingest_ts,
        source_ts,
        source_kind: SourceKind::Velociraptor,
        source_instance: config.source_instance.clone(),
        host_id,
        tenant_scope,
        severity,
        confidence,
        network_tuple,
        process_ctx,
        mitre_tactics,
        extraction: EntityExtractionInput {
            domains,
            users,
            rule_ids,
            file_hashes,
            extra_entities,
        },
        raw_ref: None,
        trace_id: None,
        span_id: None,
        redaction_state: RedactionState::RawLocal,
    }
}

fn extract_vql_process(row: &Map<String, Value>) -> Option<ProcessContext> {
    let pid = first_u32(row, &["Pid", "pid"])?;
    let exe = first_str(row, &["Exe", "exe", "Binary", "binary", "Name", "name"])
        .or_else(|| first_str(row, &["CommandLine", "cmdline"]))?;
    Some(ProcessContext {
        pid,
        ppid: first_u32(row, &["Ppid", "ppid"]),
        exe,
        cmdline: first_str(row, &["CommandLine", "cmdline", "command_line"]),
        uid: first_u32(row, &["Uid", "uid"]),
        sha256: first_str(row, &["Sha256", "sha256", "SHA256"]),
    })
}

fn extract_vql_network(row: &Map<String, Value>) -> Option<NetworkTuple> {
    let src_ip: IpAddr = first_str(row, &["SrcIp", "src_ip", "Laddr", "laddr"])?
        .parse()
        .ok()?;
    let dst_ip: IpAddr = first_str(row, &["DstIp", "dst_ip", "Raddr", "raddr"])?
        .parse()
        .ok()?;
    Some(NetworkTuple {
        src_ip,
        src_port: first_u16(row, &["SrcPort", "src_port", "Lport", "lport"]).unwrap_or(0),
        dst_ip,
        dst_port: first_u16(row, &["DstPort", "dst_port", "Rport", "rport"]).unwrap_or(0),
        proto: first_str(row, &["Proto", "proto", "Protocol", "protocol"])
            .unwrap_or_else(|| "unknown".to_owned()),
        flow_id: first_str(row, &["FlowId", "flow_id"]),
    })
}

fn extract_vql_cursor(row: &Map<String, Value>, resp: &proto::VqlResponse) -> Option<u64> {
    for key in ["Cursor", "cursor", "Seq", "seq", "Id", "id"] {
        if let Some(v) = row.get(key)
            && let Some(n) = v.as_u64()
        {
            return Some(n);
        }
    }
    if resp.timestamp > 0 {
        Some(resp.timestamp)
    } else if resp.part > 0 {
        Some(resp.part)
    } else {
        None
    }
}

fn extract_row_timestamp(row: &Map<String, Value>, frame_ts: u64) -> Option<DateTime<Utc>> {
    for key in ["Timestamp", "timestamp", "EventTime", "event_time", "ts"] {
        if let Some(val) = row.get(key)
            && let Some(dt) = parse_json_timestamp(val)
        {
            return Some(dt);
        }
    }
    if frame_ts > 0 {
        return epoch_u64_to_datetime(frame_ts);
    }
    None
}

fn parse_json_timestamp(val: &Value) -> Option<DateTime<Utc>> {
    match val {
        Value::String(s) => DateTime::parse_from_rfc3339(s.trim())
            .map(|dt| dt.with_timezone(&Utc))
            .ok()
            .or_else(|| s.trim().parse::<u64>().ok().and_then(epoch_u64_to_datetime)),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                epoch_u64_to_datetime(u)
            } else if let Some(f) = n.as_f64()
                && f.is_finite()
                && f >= 0.0
            {
                let secs = f.trunc() as i64;
                let nanos = ((f.fract()) * 1_000_000_000.0).round() as u32;
                DateTime::from_timestamp(secs, nanos.min(999_999_999))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn epoch_u64_to_datetime(raw: u64) -> Option<DateTime<Utc>> {
    if raw > 100_000_000_000_000_000 {
        // Nanoseconds
        i64::try_from(raw).ok().map(DateTime::from_timestamp_nanos)
    } else if raw > 100_000_000_000_000 {
        // Microseconds
        i64::try_from(raw)
            .ok()
            .and_then(DateTime::from_timestamp_micros)
    } else if raw > 100_000_000_000 {
        // Milliseconds
        i64::try_from(raw)
            .ok()
            .and_then(DateTime::from_timestamp_millis)
    } else {
        i64::try_from(raw)
            .ok()
            .and_then(|s| DateTime::from_timestamp(s, 0))
    }
}

fn first_str(row: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(v) = row.get(*k) {
            match v {
                Value::String(s) if !s.trim().is_empty() => return Some(s.trim().to_owned()),
                Value::Number(n) => return Some(n.to_string()),
                _ => {}
            }
        }
    }
    None
}

fn first_u32(row: &Map<String, Value>, keys: &[&str]) -> Option<u32> {
    for k in keys {
        if let Some(v) = row.get(*k) {
            if let Some(n) = v.as_u64().and_then(|u| u32::try_from(u).ok()) {
                return Some(n);
            }
            if let Some(n) = v.as_str().and_then(|s| s.trim().parse::<u32>().ok()) {
                return Some(n);
            }
        }
    }
    None
}

fn first_u16(row: &Map<String, Value>, keys: &[&str]) -> Option<u16> {
    for k in keys {
        if let Some(v) = row.get(*k) {
            if let Some(n) = v.as_u64().and_then(|u| u16::try_from(u).ok()) {
                return Some(n);
            }
            if let Some(n) = v.as_str().and_then(|s| s.trim().parse::<u16>().ok()) {
                return Some(n);
            }
        }
    }
    None
}

fn first_f64(row: &Map<String, Value>, keys: &[&str]) -> Option<f64> {
    for k in keys {
        if let Some(v) = row.get(*k) {
            if let Some(f) = v.as_f64() {
                return Some(f);
            }
            if let Some(f) = v.as_str().and_then(|s| s.trim().parse::<f64>().ok()) {
                return Some(f);
            }
        }
    }
    None
}

fn collect_strings(val: &Value, out: &mut Vec<String>) {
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
                collect_strings(item, out);
            }
        }
        _ => {}
    }
}
