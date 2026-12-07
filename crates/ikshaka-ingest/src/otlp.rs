use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use chrono::{DateTime, Utc};
use ikshaka_bus::PriorityEventBus;
use ikshaka_core::{
    ArtifactVault, BoxFuture, BusMessage, BusPayload, BusPriority, CoreError, EventBus,
    EventEnvelope, NetworkTuple, ProcessContext, RedactionState, Severity, SourceKind,
    TelemetrySource,
};
use opentelemetry_proto::tonic::collector::logs::v1::logs_service_server::{
    LogsService, LogsServiceServer,
};
use opentelemetry_proto::tonic::collector::logs::v1::{
    ExportLogsServiceRequest, ExportLogsServiceResponse,
};
use opentelemetry_proto::tonic::collector::metrics::v1::metrics_service_server::{
    MetricsService, MetricsServiceServer,
};
use opentelemetry_proto::tonic::collector::metrics::v1::{
    ExportMetricsServiceRequest, ExportMetricsServiceResponse,
};
use opentelemetry_proto::tonic::collector::trace::v1::trace_service_server::{
    TraceService, TraceServiceServer,
};
use opentelemetry_proto::tonic::collector::trace::v1::{
    ExportTraceServiceRequest, ExportTraceServiceResponse,
};
use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue, any_value};
use opentelemetry_proto::tonic::logs::v1::{LogRecord, SeverityNumber};
use opentelemetry_proto::tonic::metrics::v1::{Metric, NumberDataPoint, metric};
use opentelemetry_proto::tonic::trace::v1::{Span, status::StatusCode as OtelSpanStatusCode};
use prost::Message;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, oneshot};
use tokio::task::JoinHandle;
use tokio_rustls::{Accept, TlsAcceptor};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Request, Response as TonicResponse, Status};

use crate::error::IngestError;
use crate::normalize::{
    EntityExtractionInput, IngestDispatcher, NormalizationInput, normalize_event, parse_severity,
    severity_to_bus_priority,
};
use crate::rate_limit::{
    RateDecision, SourceRateLimiter, check_frame_bytes, emit_telemetry_shed_if_needed,
};
use crate::tls::{build_mtls_server_config, build_tls_acceptor, tonic_server_mtls_config};

/// Optional mutual TLS configuration for the embedded OTLP gRPC & OTLP/HTTP endpoints.
#[derive(Debug, Clone)]
pub struct OtlpTlsConfig {
    pub server_cert_pem: Vec<u8>,
    pub server_key_pem: Vec<u8>,
    pub client_ca_pem: Vec<u8>,
}

/// Configuration for the embedded Rust OTLP gRPC (`:4317`) and OTLP/HTTP (`:4318`) collector.
#[derive(Debug, Clone)]
pub struct OtlpConfig {
    pub grpc_addr: SocketAddr,
    pub http_addr: SocketAddr,
    pub source_instance: String,
    pub tenant_scope: String,
    pub max_frame_bytes: usize,
    pub tls: Option<OtlpTlsConfig>,
    pub p2_high_watermark: Option<usize>,
    pub max_buffer_events: usize,
}

impl Default for OtlpConfig {
    fn default() -> Self {
        Self {
            grpc_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4317),
            http_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4318),
            source_instance: "otlp-collector-01".to_owned(),
            tenant_scope: "default".to_owned(),
            max_frame_bytes: 4 * 1024 * 1024,
            tls: None,
            p2_high_watermark: None,
            max_buffer_events: 4_096,
        }
    }
}

impl OtlpConfig {
    /// Validates non-empty identifiers, positive frame/buffer limits, and optional mTLS creds.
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
        if self.max_frame_bytes == 0 {
            return Err(IngestError::Validation {
                field: "max_frame_bytes".to_owned(),
                reason: "must be positive".to_owned(),
            });
        }
        if self.max_buffer_events == 0 {
            return Err(IngestError::Validation {
                field: "max_buffer_events".to_owned(),
                reason: "must be positive".to_owned(),
            });
        }
        if self.p2_high_watermark == Some(0) {
            return Err(IngestError::Validation {
                field: "p2_high_watermark".to_owned(),
                reason: "must be positive when configured".to_owned(),
            });
        }
        if let Some(tls) = &self.tls {
            let _ = build_mtls_server_config(
                &tls.server_cert_pem,
                &tls.server_key_pem,
                &tls.client_ca_pem,
            )?;
        }
        Ok(())
    }
}

/// Counts incoming OTLP resource log/span/metric batches.
pub fn count_otlp_records(
    logs: Option<&ExportLogsServiceRequest>,
    traces: Option<&ExportTraceServiceRequest>,
    metrics: Option<&ExportMetricsServiceRequest>,
) -> usize {
    let log_count = logs
        .map(|r| {
            r.resource_logs
                .iter()
                .flat_map(|rl| &rl.scope_logs)
                .map(|sl| sl.log_records.len())
                .sum::<usize>()
        })
        .unwrap_or(0);
    let span_count = traces
        .map(|r| {
            r.resource_spans
                .iter()
                .flat_map(|rs| &rs.scope_spans)
                .map(|ss| ss.spans.len())
                .sum::<usize>()
        })
        .unwrap_or(0);
    let metric_count = metrics
        .map(|r| {
            r.resource_metrics
                .iter()
                .flat_map(|rm| &rm.scope_metrics)
                .map(|sm| sm.metrics.len())
                .sum::<usize>()
        })
        .unwrap_or(0);
    log_count + span_count + metric_count
}

struct RunningServers {
    grpc_addr: SocketAddr,
    http_addr: SocketAddr,
    grpc_shutdown: Option<oneshot::Sender<()>>,
    http_shutdown: Option<oneshot::Sender<()>>,
    grpc_handle: JoinHandle<()>,
    http_handle: JoinHandle<()>,
}

struct OtlpState {
    config: OtlpConfig,
    buffer: Mutex<VecDeque<EventEnvelope>>,
    healthy: AtomicBool,
    priority_bus: Option<Arc<PriorityEventBus>>,
    dispatcher: Option<Arc<IngestDispatcher>>,
    vault: Option<Arc<dyn ArtifactVault>>,
    rate_limiter: Option<Arc<SourceRateLimiter>>,
    shed_count: AtomicU64,
    accepted_p0_count: AtomicU64,
    accepted_total_count: AtomicU64,
    running: Mutex<Option<RunningServers>>,
}

impl OtlpState {
    fn bus_ref(&self) -> Option<&dyn EventBus> {
        self.priority_bus
            .as_ref()
            .map(|b| b.as_ref() as &dyn EventBus)
    }

    async fn ingest_items(
        &self,
        items: Vec<(NormalizationInput, Option<Vec<u8>>)>,
    ) -> Result<(), OtlpIngestError> {
        let mut shed_this_batch = 0u64;

        for (mut input, raw_bytes) in items {
            let priority = severity_to_bus_priority(input.severity);

            if let Some(limiter) = &self.rate_limiter
                && matches!(
                    limiter.admit_with_priority(&self.config.source_instance, priority, 1),
                    RateDecision::Throttled { .. }
                )
            {
                shed_this_batch += 1;
                continue;
            }

            if priority == BusPriority::P2
                && let Some(bus) = &self.priority_bus
                && let Some(watermark) = self.config.p2_high_watermark
                && bus.queue_depths().p2_ram >= watermark
            {
                shed_this_batch += 1;
                continue;
            }

            if let Some(bus) = &self.priority_bus {
                if let (Some(bytes), Some(vault)) = (raw_bytes.as_deref(), &self.vault)
                    && input.raw_ref.is_none()
                {
                    let artifact_id = vault
                        .store(bytes, priority)
                        .await
                        .map_err(|e| OtlpIngestError::Internal(e.to_string()))?;
                    input.raw_ref = Some(artifact_id);
                }
                let envelope =
                    normalize_event(input).map_err(|e| OtlpIngestError::BadInput(e.to_string()))?;
                let before_bus_shed = bus.telemetry_shed_count();
                let msg = BusMessage::new(priority, BusPayload::Event(Box::new(envelope.clone())));
                bus.publish(msg)
                    .await
                    .map_err(|e| OtlpIngestError::Internal(e.to_string()))?;
                let after_bus_shed = bus.telemetry_shed_count();
                if priority == BusPriority::P2 && after_bus_shed > before_bus_shed {
                    shed_this_batch += after_bus_shed - before_bus_shed;
                    continue;
                }
                self.record_admitted(priority, envelope).await;
            } else if let Some(dispatcher) = &self.dispatcher {
                let envelope = dispatcher
                    .dispatch(input, raw_bytes.as_deref())
                    .await
                    .map_err(|e| OtlpIngestError::Internal(e.to_string()))?;
                self.record_admitted(priority, envelope).await;
            } else {
                let can_admit = {
                    let mut guard = self.buffer.lock().await;
                    if guard.len() >= self.config.max_buffer_events {
                        if priority == BusPriority::P0 {
                            evict_lowest_priority(&mut guard);
                            true
                        } else {
                            false
                        }
                    } else {
                        true
                    }
                };
                if !can_admit {
                    shed_this_batch += 1;
                    continue;
                }
                if let (Some(bytes), Some(vault)) = (raw_bytes.as_deref(), &self.vault)
                    && input.raw_ref.is_none()
                {
                    let artifact_id = vault
                        .store(bytes, priority)
                        .await
                        .map_err(|e| OtlpIngestError::Internal(e.to_string()))?;
                    input.raw_ref = Some(artifact_id);
                }
                let envelope =
                    normalize_event(input).map_err(|e| OtlpIngestError::BadInput(e.to_string()))?;
                self.record_admitted(priority, envelope).await;
            }
        }

        if shed_this_batch > 0 {
            let prev = self.shed_count.fetch_add(shed_this_batch, Ordering::AcqRel);
            let total = prev + shed_this_batch;
            if let Some(bus) = self.bus_ref()
                && (prev == 0 || total / 64 > prev / 64)
            {
                let _ = emit_telemetry_shed_if_needed(bus, total, "otlp_p2_backpressure").await;
            }
            return Err(OtlpIngestError::Backpressure {
                shed_count: shed_this_batch,
            });
        }

        Ok(())
    }

    async fn record_admitted(&self, priority: BusPriority, envelope: EventEnvelope) {
        self.accepted_total_count.fetch_add(1, Ordering::Relaxed);
        if priority == BusPriority::P0 {
            self.accepted_p0_count.fetch_add(1, Ordering::Relaxed);
        }
        let mut guard = self.buffer.lock().await;
        if guard.len() >= self.config.max_buffer_events {
            if priority == BusPriority::P0 {
                evict_lowest_priority(&mut guard);
            } else {
                let _ = guard.pop_front();
            }
        }
        guard.push_back(envelope);
    }
}

fn evict_lowest_priority(queue: &mut VecDeque<EventEnvelope>) {
    if let Some(pos) = queue
        .iter()
        .position(|e| severity_to_bus_priority(e.severity) == BusPriority::P2)
        .or_else(|| {
            queue
                .iter()
                .position(|e| severity_to_bus_priority(e.severity) == BusPriority::P1)
        })
    {
        let _ = queue.remove(pos);
    }
}

enum OtlpIngestError {
    Backpressure { shed_count: u64 },
    BadInput(String),
    Internal(String),
}

impl From<OtlpIngestError> for Status {
    fn from(err: OtlpIngestError) -> Self {
        match err {
            OtlpIngestError::Backpressure { shed_count } => Status::resource_exhausted(format!(
                "OTLP backpressure: shed {shed_count} P2 telemetry record(s)"
            )),
            OtlpIngestError::BadInput(msg) => Status::invalid_argument(msg),
            OtlpIngestError::Internal(msg) => Status::internal(msg),
        }
    }
}

/// Embedded OTLP gRPC (`:4317`) & OTLP/HTTP (`:4318`) `TelemetrySource` collector.
pub struct OtlpSource {
    state: Arc<OtlpState>,
}

impl OtlpSource {
    /// Creates a new disconnected `OtlpSource`.
    pub fn new(config: OtlpConfig) -> Self {
        Self {
            state: Arc::new(OtlpState {
                config,
                buffer: Mutex::new(VecDeque::new()),
                healthy: AtomicBool::new(false),
                priority_bus: None,
                dispatcher: None,
                vault: None,
                rate_limiter: None,
                shed_count: AtomicU64::new(0),
                accepted_p0_count: AtomicU64::new(0),
                accepted_total_count: AtomicU64::new(0),
                running: Mutex::new(None),
            }),
        }
    }

    /// Wires a `PriorityEventBus` for `ING-03` saturation detection, `P0` durability, and `P2` shedding.
    pub fn with_priority_bus(mut self, bus: Arc<PriorityEventBus>) -> Self {
        if let Some(st) = Arc::get_mut(&mut self.state) {
            st.priority_bus = Some(bus);
        }
        self
    }

    /// Wires a generic `IngestDispatcher` (used when a custom `EventBus` is preferred).
    pub fn with_dispatcher(mut self, dispatcher: Arc<IngestDispatcher>) -> Self {
        if let Some(st) = Arc::get_mut(&mut self.state) {
            st.dispatcher = Some(dispatcher);
        }
        self
    }

    /// Attaches an `ArtifactVault` for optional raw OTLP record persistence.
    pub fn with_vault(mut self, vault: Arc<dyn ArtifactVault>) -> Self {
        if let Some(st) = Arc::get_mut(&mut self.state) {
            st.vault = Some(vault);
        }
        self
    }

    /// Attaches a per-source `SourceRateLimiter` enforcing `P0` bypass and `P2` throttling.
    pub fn with_rate_limiter(mut self, limiter: Arc<SourceRateLimiter>) -> Self {
        if let Some(st) = Arc::get_mut(&mut self.state) {
            st.rate_limiter = Some(limiter);
        }
        self
    }

    /// Returns the OTLP collector configuration.
    pub fn config(&self) -> &OtlpConfig {
        &self.state.config
    }

    /// Returns total `P2` telemetry records shed due to rate limiting or bus backpressure.
    pub fn shed_count(&self) -> u64 {
        self.state.shed_count.load(Ordering::Acquire)
    }

    /// Returns total `P0` alerts accepted.
    pub fn accepted_p0_count(&self) -> u64 {
        self.state.accepted_p0_count.load(Ordering::Relaxed)
    }

    /// Returns total OTLP events admitted across all priority tiers.
    pub fn accepted_total_count(&self) -> u64 {
        self.state.accepted_total_count.load(Ordering::Relaxed)
    }

    /// Returns the currently bound gRPC listener address, if started.
    pub async fn bound_grpc_addr(&self) -> Option<SocketAddr> {
        self.state
            .running
            .lock()
            .await
            .as_ref()
            .map(|r| r.grpc_addr)
    }

    /// Returns the currently bound HTTP listener address, if started.
    pub async fn bound_http_addr(&self) -> Option<SocketAddr> {
        self.state
            .running
            .lock()
            .await
            .as_ref()
            .map(|r| r.http_addr)
    }

    /// Builds the `/v1/{logs,traces,metrics}` OTLP/HTTP `axum::Router`.
    pub fn http_router(&self) -> Router {
        Router::new()
            .route("/v1/logs", post(http_export_logs))
            .route("/v1/traces", post(http_export_traces))
            .route("/v1/metrics", post(http_export_metrics))
            .with_state(Arc::clone(&self.state))
    }

    /// Normalizes an `ExportLogsServiceRequest` into canonical `EventEnvelope` v1 items.
    pub fn normalize_logs_request(
        &self,
        req: &ExportLogsServiceRequest,
        ingest_ts: DateTime<Utc>,
    ) -> Result<Vec<EventEnvelope>, IngestError> {
        let mut out = Vec::new();
        for (input, _) in logs_request_to_inputs(&self.state.config, req, ingest_ts) {
            out.push(normalize_event(input)?);
        }
        Ok(out)
    }

    /// Normalizes an `ExportTraceServiceRequest` into canonical `EventEnvelope` v1 items.
    pub fn normalize_trace_request(
        &self,
        req: &ExportTraceServiceRequest,
        ingest_ts: DateTime<Utc>,
    ) -> Result<Vec<EventEnvelope>, IngestError> {
        let mut out = Vec::new();
        for (input, _) in trace_request_to_inputs(&self.state.config, req, ingest_ts) {
            out.push(normalize_event(input)?);
        }
        Ok(out)
    }

    /// Normalizes an `ExportMetricsServiceRequest` into canonical `EventEnvelope` v1 items.
    pub fn normalize_metrics_request(
        &self,
        req: &ExportMetricsServiceRequest,
        ingest_ts: DateTime<Utc>,
    ) -> Result<Vec<EventEnvelope>, IngestError> {
        let mut out = Vec::new();
        for (input, _) in metrics_request_to_inputs(&self.state.config, req, ingest_ts) {
            out.push(normalize_event(input)?);
        }
        Ok(out)
    }

    /// Binds and starts embedded OTLP gRPC and OTLP/HTTP listeners (supporting `:0` ephemeral ports).
    pub async fn start(&self) -> Result<(SocketAddr, SocketAddr), IngestError> {
        self.state.config.validate()?;
        let mut running_guard = self.state.running.lock().await;
        if let Some(existing) = running_guard.as_ref() {
            return Ok((existing.grpc_addr, existing.http_addr));
        }

        let grpc_listener = TcpListener::bind(self.state.config.grpc_addr).await?;
        let grpc_addr = grpc_listener.local_addr()?;
        let http_listener = TcpListener::bind(self.state.config.http_addr).await?;
        let http_addr = http_listener.local_addr()?;

        let (grpc_tx, grpc_rx) = oneshot::channel::<()>();
        let (http_tx, http_rx) = oneshot::channel::<()>();

        let max_bytes = self.state.config.max_frame_bytes;
        let grpc_service = OtlpGrpcService {
            state: Arc::clone(&self.state),
        };
        let logs_svc =
            LogsServiceServer::new(grpc_service.clone()).max_decoding_message_size(max_bytes);
        let trace_svc =
            TraceServiceServer::new(grpc_service.clone()).max_decoding_message_size(max_bytes);
        let metrics_svc =
            MetricsServiceServer::new(grpc_service).max_decoding_message_size(max_bytes);

        let mut builder = tonic::transport::Server::builder();
        if let Some(tls) = &self.state.config.tls {
            let tonic_tls = tonic_server_mtls_config(
                &tls.server_cert_pem,
                &tls.server_key_pem,
                &tls.client_ca_pem,
            );
            builder = builder
                .tls_config(tonic_tls)
                .map_err(|e| IngestError::Tls(e.to_string()))?;
        }
        let grpc_incoming = TcpListenerStream::new(grpc_listener);
        let grpc_handle = tokio::spawn(async move {
            let _ = builder
                .add_service(logs_svc)
                .add_service(trace_svc)
                .add_service(metrics_svc)
                .serve_with_incoming_shutdown(grpc_incoming, async {
                    let _ = grpc_rx.await;
                })
                .await;
        });

        let router = self.http_router();
        let http_tls = match &self.state.config.tls {
            Some(tls) => Some(build_tls_acceptor(build_mtls_server_config(
                &tls.server_cert_pem,
                &tls.server_key_pem,
                &tls.client_ca_pem,
            )?)),
            None => None,
        };
        let http_handle = tokio::spawn(async move {
            match http_tls {
                Some(acceptor) => {
                    let _ = axum::serve(
                        MtlsTcpListener {
                            tcp: http_listener,
                            acceptor,
                        },
                        router,
                    )
                    .with_graceful_shutdown(async {
                        let _ = http_rx.await;
                    })
                    .await;
                }
                None => {
                    let _ = axum::serve(http_listener, router)
                        .with_graceful_shutdown(async {
                            let _ = http_rx.await;
                        })
                        .await;
                }
            }
        });

        *running_guard = Some(RunningServers {
            grpc_addr,
            http_addr,
            grpc_shutdown: Some(grpc_tx),
            http_shutdown: Some(http_tx),
            grpc_handle,
            http_handle,
        });
        self.state.healthy.store(true, Ordering::Release);
        Ok((grpc_addr, http_addr))
    }

    /// Gracefully stops both embedded OTLP listeners.
    pub async fn shutdown(&self) {
        self.state.healthy.store(false, Ordering::Release);
        let running = self.state.running.lock().await.take();
        if let Some(mut srv) = running {
            if let Some(tx) = srv.grpc_shutdown.take() {
                let _ = tx.send(());
            }
            if let Some(tx) = srv.http_shutdown.take() {
                let _ = tx.send(());
            }
            let _ = srv.grpc_handle.await;
            let _ = srv.http_handle.await;
        }
    }
}

impl TelemetrySource for OtlpSource {
    fn source_kind(&self) -> SourceKind {
        SourceKind::Otel
    }

    fn source_instance(&self) -> &str {
        &self.state.config.source_instance
    }

    fn poll_batch(
        &self,
        max_events: usize,
    ) -> BoxFuture<'_, Result<Vec<EventEnvelope>, CoreError>> {
        Box::pin(async move {
            if !self.state.healthy.load(Ordering::Acquire) {
                return Err(CoreError::BackendUnavailable(
                    "OTLP collector listener is not started".to_owned(),
                ));
            }
            let mut guard = self.state.buffer.lock().await;
            let count = max_events.min(guard.len());
            Ok(guard.drain(..count).collect())
        })
    }

    fn health_status(&self) -> BoxFuture<'_, Result<bool, CoreError>> {
        Box::pin(async move { Ok(self.state.healthy.load(Ordering::Acquire)) })
    }
}

#[derive(Clone)]
struct OtlpGrpcService {
    state: Arc<OtlpState>,
}

#[tonic::async_trait]
impl LogsService for OtlpGrpcService {
    async fn export(
        &self,
        request: Request<ExportLogsServiceRequest>,
    ) -> Result<TonicResponse<ExportLogsServiceResponse>, Status> {
        let req = request.into_inner();
        let encoded_len = req.encoded_len();
        if encoded_len > self.state.config.max_frame_bytes {
            return Err(Status::resource_exhausted(format!(
                "OTLP logs payload {encoded_len} exceeds max_frame_bytes {}",
                self.state.config.max_frame_bytes
            )));
        }
        let items = logs_request_to_inputs(&self.state.config, &req, Utc::now());
        self.state.ingest_items(items).await?;
        Ok(TonicResponse::new(ExportLogsServiceResponse {
            partial_success: None,
        }))
    }
}

#[tonic::async_trait]
impl TraceService for OtlpGrpcService {
    async fn export(
        &self,
        request: Request<ExportTraceServiceRequest>,
    ) -> Result<TonicResponse<ExportTraceServiceResponse>, Status> {
        let req = request.into_inner();
        let encoded_len = req.encoded_len();
        if encoded_len > self.state.config.max_frame_bytes {
            return Err(Status::resource_exhausted(format!(
                "OTLP trace payload {encoded_len} exceeds max_frame_bytes {}",
                self.state.config.max_frame_bytes
            )));
        }
        let items = trace_request_to_inputs(&self.state.config, &req, Utc::now());
        self.state.ingest_items(items).await?;
        Ok(TonicResponse::new(ExportTraceServiceResponse {
            partial_success: None,
        }))
    }
}

#[tonic::async_trait]
impl MetricsService for OtlpGrpcService {
    async fn export(
        &self,
        request: Request<ExportMetricsServiceRequest>,
    ) -> Result<TonicResponse<ExportMetricsServiceResponse>, Status> {
        let req = request.into_inner();
        let encoded_len = req.encoded_len();
        if encoded_len > self.state.config.max_frame_bytes {
            return Err(Status::resource_exhausted(format!(
                "OTLP metrics payload {encoded_len} exceeds max_frame_bytes {}",
                self.state.config.max_frame_bytes
            )));
        }
        let items = metrics_request_to_inputs(&self.state.config, &req, Utc::now());
        self.state.ingest_items(items).await?;
        Ok(TonicResponse::new(ExportMetricsServiceResponse {
            partial_success: None,
        }))
    }
}

async fn http_export_logs(
    State(state): State<Arc<OtlpState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_http_export(
        state,
        headers,
        body,
        decode_otlp_message::<ExportLogsServiceRequest>,
        logs_request_to_inputs,
        || ExportLogsServiceResponse {
            partial_success: None,
        },
    )
    .await
}

async fn http_export_traces(
    State(state): State<Arc<OtlpState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_http_export(
        state,
        headers,
        body,
        decode_otlp_message::<ExportTraceServiceRequest>,
        trace_request_to_inputs,
        || ExportTraceServiceResponse {
            partial_success: None,
        },
    )
    .await
}

async fn http_export_metrics(
    State(state): State<Arc<OtlpState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_http_export(
        state,
        headers,
        body,
        decode_otlp_message::<ExportMetricsServiceRequest>,
        metrics_request_to_inputs,
        || ExportMetricsServiceResponse {
            partial_success: None,
        },
    )
    .await
}

async fn handle_http_export<Req, Resp, D, M, R>(
    state: Arc<OtlpState>,
    headers: HeaderMap,
    body: Bytes,
    decode_fn: D,
    map_fn: M,
    resp_fn: R,
) -> Response
where
    Resp: Message + serde::Serialize,
    D: FnOnce(&HeaderMap, &[u8]) -> Result<(Req, bool), String>,
    M: FnOnce(&OtlpConfig, &Req, DateTime<Utc>) -> Vec<(NormalizationInput, Option<Vec<u8>>)>,
    R: FnOnce() -> Resp,
{
    if let Err(err) = check_frame_bytes(body.len(), state.config.max_frame_bytes) {
        return (StatusCode::PAYLOAD_TOO_LARGE, err.to_string()).into_response();
    }
    let (req, is_json) = match decode_fn(&headers, &body) {
        Ok(v) => v,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };
    let items = map_fn(&state.config, &req, Utc::now());
    match state.ingest_items(items).await {
        Ok(()) => {
            let resp = resp_fn();
            if is_json {
                let bytes = serde_json::to_vec(&resp).unwrap_or_default();
                (
                    StatusCode::OK,
                    [(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    )],
                    bytes,
                )
                    .into_response()
            } else {
                (
                    StatusCode::OK,
                    [(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/x-protobuf"),
                    )],
                    resp.encode_to_vec(),
                )
                    .into_response()
            }
        }
        Err(OtlpIngestError::Backpressure { shed_count }) => (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, HeaderValue::from_static("1"))],
            format!("OTLP backpressure: shed {shed_count} P2 telemetry record(s)"),
        )
            .into_response(),
        Err(OtlpIngestError::BadInput(msg)) => (StatusCode::BAD_REQUEST, msg).into_response(),
        Err(OtlpIngestError::Internal(msg)) => {
            (StatusCode::INTERNAL_SERVER_ERROR, msg).into_response()
        }
    }
}

fn decode_otlp_message<T>(headers: &HeaderMap, body: &[u8]) -> Result<(T, bool), String>
where
    T: Message + Default + serde::de::DeserializeOwned,
{
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("json"));

    if is_json {
        let msg = serde_json::from_slice::<T>(body)
            .map_err(|e| format!("invalid OTLP JSON payload: {e}"))?;
        Ok((msg, true))
    } else {
        let msg = T::decode(body).map_err(|e| format!("invalid OTLP protobuf payload: {e}"))?;
        Ok((msg, false))
    }
}

fn logs_request_to_inputs(
    config: &OtlpConfig,
    req: &ExportLogsServiceRequest,
    ingest_ts: DateTime<Utc>,
) -> Vec<(NormalizationInput, Option<Vec<u8>>)> {
    let mut out = Vec::new();
    for rl in &req.resource_logs {
        let res_attrs = collect_kv_map(
            rl.resource
                .as_ref()
                .map(|r| r.attributes.as_slice())
                .unwrap_or(&[]),
        );
        for sl in &rl.scope_logs {
            for rec in &sl.log_records {
                let sig_attrs = collect_kv_map(&rec.attributes);
                let source_ts = otlp_log_timestamp(rec).unwrap_or(ingest_ts);
                let severity = map_log_severity(rec, &sig_attrs);
                let trace_id = encode_hex_id(&rec.trace_id, 16);
                let span_id = encode_hex_id(&rec.span_id, 8);
                let extra_rule =
                    (!rec.event_name.trim().is_empty()).then(|| rec.event_name.trim().to_owned());
                let raw = serde_json::to_vec(rec).ok();

                let input = build_normalization_input(
                    config, &res_attrs, &sig_attrs, source_ts, ingest_ts, severity, 0.85, trace_id,
                    span_id, extra_rule,
                );
                out.push((input, raw));
            }
        }
    }
    out
}

fn trace_request_to_inputs(
    config: &OtlpConfig,
    req: &ExportTraceServiceRequest,
    ingest_ts: DateTime<Utc>,
) -> Vec<(NormalizationInput, Option<Vec<u8>>)> {
    let mut out = Vec::new();
    for rs in &req.resource_spans {
        let res_attrs = collect_kv_map(
            rs.resource
                .as_ref()
                .map(|r| r.attributes.as_slice())
                .unwrap_or(&[]),
        );
        for ss in &rs.scope_spans {
            for span in &ss.spans {
                let sig_attrs = collect_kv_map(&span.attributes);
                let source_ts = otlp_span_timestamp(span).unwrap_or(ingest_ts);
                let severity = map_span_severity(span, &sig_attrs);
                let trace_id = encode_hex_id(&span.trace_id, 16);
                let span_id = encode_hex_id(&span.span_id, 8);
                let extra_rule =
                    (!span.name.trim().is_empty()).then(|| span.name.trim().to_owned());
                let raw = serde_json::to_vec(span).ok();

                let input = build_normalization_input(
                    config, &res_attrs, &sig_attrs, source_ts, ingest_ts, severity, 0.85, trace_id,
                    span_id, extra_rule,
                );
                out.push((input, raw));
            }
        }
    }
    out
}

fn metrics_request_to_inputs(
    config: &OtlpConfig,
    req: &ExportMetricsServiceRequest,
    ingest_ts: DateTime<Utc>,
) -> Vec<(NormalizationInput, Option<Vec<u8>>)> {
    let mut out = Vec::new();
    for rm in &req.resource_metrics {
        let res_attrs = collect_kv_map(
            rm.resource
                .as_ref()
                .map(|r| r.attributes.as_slice())
                .unwrap_or(&[]),
        );
        for sm in &rm.scope_metrics {
            for metric in &sm.metrics {
                let (sig_attrs, ts_nanos) = extract_metric_point_metadata(metric);
                let source_ts = ts_nanos
                    .filter(|&ns| ns > 0)
                    .map(nanos_to_datetime)
                    .unwrap_or(ingest_ts);
                let severity = attr_severity(&sig_attrs).unwrap_or(Severity::Info);
                let extra_rule =
                    (!metric.name.trim().is_empty()).then(|| metric.name.trim().to_owned());
                let raw = serde_json::to_vec(metric).ok();

                let input = build_normalization_input(
                    config, &res_attrs, &sig_attrs, source_ts, ingest_ts, severity, 0.8, None,
                    None, extra_rule,
                );
                out.push((input, raw));
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn build_normalization_input(
    config: &OtlpConfig,
    res_attrs: &BTreeMap<String, AttrVal>,
    sig_attrs: &BTreeMap<String, AttrVal>,
    source_ts: DateTime<Utc>,
    ingest_ts: DateTime<Utc>,
    severity: Severity,
    default_confidence: f64,
    trace_id: Option<String>,
    span_id: Option<String>,
    extra_rule_id: Option<String>,
) -> NormalizationInput {
    let host_id = lookup_str(
        sig_attrs,
        res_attrs,
        &[
            "host.name",
            "host.id",
            "service.instance.id",
            "service.name",
        ],
    );
    let tenant_scope = lookup_str(sig_attrs, res_attrs, &["tenant.id", "ikshaka.tenant"])
        .unwrap_or_else(|| config.tenant_scope.clone());

    let confidence = lookup_f64(sig_attrs, res_attrs, &["confidence", "ikshaka.confidence"])
        .filter(|v| v.is_finite() && (0.0..=1.0).contains(v))
        .unwrap_or(default_confidence);

    let network_tuple = extract_otel_network(sig_attrs, res_attrs);
    let process_ctx = extract_otel_process(sig_attrs, res_attrs);

    let mut domains = Vec::new();
    for key in ["dns.question.name", "url.domain"] {
        if let Some(v) = lookup_str(sig_attrs, res_attrs, &[key]) {
            domains.push(v);
        }
    }
    if let Some(srv) = lookup_str(sig_attrs, res_attrs, &["server.address"])
        && srv.parse::<IpAddr>().is_err()
    {
        domains.push(srv);
    }

    let mut users = Vec::new();
    if let Some(u) = lookup_str(sig_attrs, res_attrs, &["user.name", "enduser.id"]) {
        users.push(u);
    }

    let mut rule_ids = Vec::new();
    if let Some(r) = extra_rule_id {
        rule_ids.push(r);
    }
    for key in ["security_rule.name", "security_rule.uuid", "rule.id"] {
        if let Some(v) = lookup_str(sig_attrs, res_attrs, &[key]) {
            rule_ids.push(v);
        }
    }

    let mut file_hashes = Vec::new();
    for key in [
        "file.hash.sha256",
        "file.hash.sha1",
        "file.hash.md5",
        "process.executable.sha256",
    ] {
        if let Some(v) = lookup_str(sig_attrs, res_attrs, &[key]) {
            file_hashes.push(v);
        }
    }

    let mut mitre_tactics = Vec::new();
    for key in [
        "mitre.tactic",
        "mitre.technique",
        "threat.tactic.id",
        "threat.technique.id",
        "mitre.tactics",
    ] {
        if let Some(v) = lookup_attr(sig_attrs, res_attrs, key) {
            mitre_tactics.extend(v.as_string_list());
        }
    }

    NormalizationInput {
        ingest_ts,
        source_ts,
        source_kind: SourceKind::Otel,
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
            extra_entities: Vec::new(),
        },
        raw_ref: None,
        trace_id,
        span_id,
        redaction_state: RedactionState::RawLocal,
    }
}

#[derive(Clone)]
enum AttrVal {
    Str(String),
    Int(i64),
    Float(f64),
    List(Vec<String>),
}

impl AttrVal {
    fn as_str(&self) -> Option<String> {
        match self {
            Self::Str(s) => (!s.trim().is_empty()).then(|| s.trim().to_owned()),
            Self::Int(i) => Some(i.to_string()),
            Self::Float(f) => Some(f.to_string()),
            Self::List(items) => items.first().cloned(),
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(i) => Some(*i),
            Self::Str(s) => s.trim().parse().ok(),
            _ => None,
        }
    }

    fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Float(f) => Some(*f),
            Self::Int(i) => Some(*i as f64),
            Self::Str(s) => s.trim().parse().ok(),
            _ => None,
        }
    }

    fn as_string_list(&self) -> Vec<String> {
        match self {
            Self::Str(s) => s
                .split(',')
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
                .collect(),
            Self::List(items) => items.clone(),
            _ => Vec::new(),
        }
    }
}

fn collect_kv_map(kvs: &[KeyValue]) -> BTreeMap<String, AttrVal> {
    let mut map = BTreeMap::new();
    for kv in kvs {
        if let Some(val) = kv.value.as_ref().and_then(convert_any_value) {
            map.insert(kv.key.clone(), val);
        }
    }
    map
}

fn convert_any_value(any: &AnyValue) -> Option<AttrVal> {
    match any.value.as_ref()? {
        any_value::Value::StringValue(s) => Some(AttrVal::Str(s.clone())),
        any_value::Value::IntValue(i) => Some(AttrVal::Int(*i)),
        any_value::Value::DoubleValue(f) => Some(AttrVal::Float(*f)),
        any_value::Value::BoolValue(b) => Some(AttrVal::Str(b.to_string())),
        any_value::Value::ArrayValue(arr) => {
            let items = arr
                .values
                .iter()
                .filter_map(convert_any_value)
                .filter_map(|v| v.as_str())
                .collect();
            Some(AttrVal::List(items))
        }
        any_value::Value::KvlistValue(_)
        | any_value::Value::BytesValue(_)
        | any_value::Value::StringValueStrindex(_) => None,
    }
}

fn lookup_attr<'a>(
    sig: &'a BTreeMap<String, AttrVal>,
    res: &'a BTreeMap<String, AttrVal>,
    key: &str,
) -> Option<&'a AttrVal> {
    sig.get(key).or_else(|| res.get(key))
}

fn lookup_str(
    sig: &BTreeMap<String, AttrVal>,
    res: &BTreeMap<String, AttrVal>,
    keys: &[&str],
) -> Option<String> {
    keys.iter()
        .find_map(|k| lookup_attr(sig, res, k).and_then(AttrVal::as_str))
}

fn lookup_u32(
    sig: &BTreeMap<String, AttrVal>,
    res: &BTreeMap<String, AttrVal>,
    keys: &[&str],
) -> Option<u32> {
    keys.iter().find_map(|k| {
        lookup_attr(sig, res, k)
            .and_then(AttrVal::as_i64)
            .and_then(|v| u32::try_from(v).ok())
    })
}

fn lookup_u16(
    sig: &BTreeMap<String, AttrVal>,
    res: &BTreeMap<String, AttrVal>,
    keys: &[&str],
) -> Option<u16> {
    keys.iter().find_map(|k| {
        lookup_attr(sig, res, k)
            .and_then(AttrVal::as_i64)
            .and_then(|v| u16::try_from(v).ok())
    })
}

fn lookup_f64(
    sig: &BTreeMap<String, AttrVal>,
    res: &BTreeMap<String, AttrVal>,
    keys: &[&str],
) -> Option<f64> {
    keys.iter()
        .find_map(|k| lookup_attr(sig, res, k).and_then(AttrVal::as_f64))
}

fn extract_otel_network(
    sig: &BTreeMap<String, AttrVal>,
    res: &BTreeMap<String, AttrVal>,
) -> Option<NetworkTuple> {
    let src_ip: IpAddr = lookup_str(
        sig,
        res,
        &[
            "source.address",
            "source.ip",
            "client.address",
            "network.peer.address",
            "net.peer.ip",
        ],
    )?
    .parse()
    .ok()?;
    let dst_ip: IpAddr = lookup_str(
        sig,
        res,
        &[
            "destination.address",
            "destination.ip",
            "server.address",
            "net.host.ip",
        ],
    )?
    .parse()
    .ok()?;

    Some(NetworkTuple {
        src_ip,
        src_port: lookup_u16(
            sig,
            res,
            &[
                "source.port",
                "client.port",
                "network.peer.port",
                "net.peer.port",
            ],
        )
        .unwrap_or(0),
        dst_ip,
        dst_port: lookup_u16(
            sig,
            res,
            &["destination.port", "server.port", "net.host.port"],
        )
        .unwrap_or(0),
        proto: lookup_str(sig, res, &["network.transport", "network.protocol"])
            .unwrap_or_else(|| "unknown".to_owned()),
        flow_id: lookup_str(sig, res, &["network.flow.id", "flow_id"]),
    })
}

fn extract_otel_process(
    sig: &BTreeMap<String, AttrVal>,
    res: &BTreeMap<String, AttrVal>,
) -> Option<ProcessContext> {
    let pid = lookup_u32(sig, res, &["process.pid"])?;
    let exe = lookup_str(
        sig,
        res,
        &[
            "process.executable.path",
            "process.executable.name",
            "process.command_line",
        ],
    )?;
    Some(ProcessContext {
        pid,
        ppid: lookup_u32(sig, res, &["process.parent_pid"]),
        exe,
        cmdline: lookup_str(sig, res, &["process.command_line"]),
        uid: lookup_u32(sig, res, &["process.owner_uid", "user.id"]),
        sha256: lookup_str(sig, res, &["process.executable.sha256", "file.hash.sha256"]),
    })
}

fn attr_severity(sig: &BTreeMap<String, AttrVal>) -> Option<Severity> {
    for key in ["severity", "ikshaka.severity", "security_rule.severity"] {
        if let Some(val) = sig.get(key).and_then(AttrVal::as_str)
            && let Some(sev) = parse_severity(&val)
        {
            return Some(sev);
        }
    }
    None
}

fn map_log_severity(rec: &LogRecord, sig: &BTreeMap<String, AttrVal>) -> Severity {
    if let Some(sev) = attr_severity(sig) {
        return sev;
    }
    let text_sev = parse_severity(&rec.severity_text);
    let num = SeverityNumber::try_from(rec.severity_number).unwrap_or(SeverityNumber::Unspecified);
    match num {
        SeverityNumber::Fatal
        | SeverityNumber::Fatal2
        | SeverityNumber::Fatal3
        | SeverityNumber::Fatal4 => Severity::Critical,
        SeverityNumber::Error
        | SeverityNumber::Error2
        | SeverityNumber::Error3
        | SeverityNumber::Error4 => match text_sev {
            Some(Severity::Critical) => Severity::Critical,
            _ => Severity::High,
        },
        SeverityNumber::Warn
        | SeverityNumber::Warn2
        | SeverityNumber::Warn3
        | SeverityNumber::Warn4 => Severity::Medium,
        SeverityNumber::Info
        | SeverityNumber::Info2
        | SeverityNumber::Info3
        | SeverityNumber::Info4 => match text_sev {
            Some(Severity::Low) => Severity::Low,
            _ => Severity::Info,
        },
        SeverityNumber::Trace
        | SeverityNumber::Trace2
        | SeverityNumber::Trace3
        | SeverityNumber::Trace4
        | SeverityNumber::Debug
        | SeverityNumber::Debug2
        | SeverityNumber::Debug3
        | SeverityNumber::Debug4 => Severity::Info,
        SeverityNumber::Unspecified => text_sev.unwrap_or(Severity::Info),
    }
}

fn map_span_severity(span: &Span, sig: &BTreeMap<String, AttrVal>) -> Severity {
    if let Some(sev) = attr_severity(sig) {
        return sev;
    }
    if let Some(status) = &span.status
        && status.code == OtelSpanStatusCode::Error as i32
    {
        return Severity::High;
    }
    Severity::Info
}

fn extract_metric_point_metadata(metric: &Metric) -> (BTreeMap<String, AttrVal>, Option<u64>) {
    let mut attrs = collect_kv_map(&metric.metadata);
    let mut ts_nanos: Option<u64> = None;

    let merge_attrs_and_ts = |pt_attrs: &[KeyValue],
                              time_ns: u64,
                              start_ns: u64,
                              attrs: &mut BTreeMap<String, AttrVal>,
                              ts: &mut Option<u64>| {
        for (k, v) in collect_kv_map(pt_attrs) {
            attrs.insert(k, v);
        }
        if time_ns > 0 {
            *ts = Some(time_ns);
        } else if start_ns > 0 && ts.is_none() {
            *ts = Some(start_ns);
        }
    };

    let merge_number_pt =
        |pt: &NumberDataPoint, attrs: &mut BTreeMap<String, AttrVal>, ts: &mut Option<u64>| {
            merge_attrs_and_ts(
                &pt.attributes,
                pt.time_unix_nano,
                pt.start_time_unix_nano,
                attrs,
                ts,
            );
        };

    match &metric.data {
        Some(metric::Data::Gauge(g)) => {
            if let Some(pt) = g.data_points.first() {
                merge_number_pt(pt, &mut attrs, &mut ts_nanos);
            }
        }
        Some(metric::Data::Sum(s)) => {
            if let Some(pt) = s.data_points.first() {
                merge_number_pt(pt, &mut attrs, &mut ts_nanos);
            }
        }
        Some(metric::Data::Histogram(h)) => {
            if let Some(pt) = h.data_points.first() {
                merge_attrs_and_ts(
                    &pt.attributes,
                    pt.time_unix_nano,
                    pt.start_time_unix_nano,
                    &mut attrs,
                    &mut ts_nanos,
                );
            }
        }
        Some(metric::Data::ExponentialHistogram(eh)) => {
            if let Some(pt) = eh.data_points.first() {
                merge_attrs_and_ts(
                    &pt.attributes,
                    pt.time_unix_nano,
                    pt.start_time_unix_nano,
                    &mut attrs,
                    &mut ts_nanos,
                );
            }
        }
        Some(metric::Data::Summary(sum)) => {
            if let Some(pt) = sum.data_points.first() {
                merge_attrs_and_ts(
                    &pt.attributes,
                    pt.time_unix_nano,
                    pt.start_time_unix_nano,
                    &mut attrs,
                    &mut ts_nanos,
                );
            }
        }
        None => {}
    }

    (attrs, ts_nanos)
}

fn otlp_log_timestamp(rec: &LogRecord) -> Option<DateTime<Utc>> {
    if rec.time_unix_nano > 0 {
        Some(nanos_to_datetime(rec.time_unix_nano))
    } else if rec.observed_time_unix_nano > 0 {
        Some(nanos_to_datetime(rec.observed_time_unix_nano))
    } else {
        None
    }
}

fn otlp_span_timestamp(span: &Span) -> Option<DateTime<Utc>> {
    if span.start_time_unix_nano > 0 {
        Some(nanos_to_datetime(span.start_time_unix_nano))
    } else if span.end_time_unix_nano > 0 {
        Some(nanos_to_datetime(span.end_time_unix_nano))
    } else {
        None
    }
}

fn nanos_to_datetime(ns: u64) -> DateTime<Utc> {
    DateTime::from_timestamp_nanos(i64::try_from(ns).unwrap_or(i64::MAX))
}

fn encode_hex_id(bytes: &[u8], expected_len: usize) -> Option<String> {
    if bytes.len() != expected_len || bytes.iter().all(|&b| b == 0) {
        return None;
    }
    let mut out = String::with_capacity(expected_len * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    Some(out)
}

struct LazyHandshakeStream {
    state: LazyStreamState,
}

enum LazyStreamState {
    Handshaking(Accept<TcpStream>),
    Streaming(tokio_rustls::server::TlsStream<TcpStream>),
    Broken,
}

impl LazyHandshakeStream {
    fn new(accept: Accept<TcpStream>) -> Self {
        Self {
            state: LazyStreamState::Handshaking(accept),
        }
    }

    fn poll_until_ready(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.state {
            LazyStreamState::Handshaking(accept) => match Pin::new(accept).poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(tls)) => {
                    self.state = LazyStreamState::Streaming(tls);
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(e)) => {
                    self.state = LazyStreamState::Broken;
                    Poll::Ready(Err(e))
                }
            },
            LazyStreamState::Streaming(_) => Poll::Ready(Ok(())),
            LazyStreamState::Broken => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "mTLS handshake failed",
            ))),
        }
    }
}

impl AsyncRead for LazyHandshakeStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if let Poll::Ready(res) = self.poll_until_ready(cx) {
            if let Err(e) = res {
                return Poll::Ready(Err(e));
            }
            if let LazyStreamState::Streaming(tls) = &mut self.state {
                return Pin::new(tls).poll_read(cx, buf);
            }
        }
        Poll::Pending
    }
}

impl AsyncWrite for LazyHandshakeStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if let Poll::Ready(res) = self.poll_until_ready(cx) {
            if let Err(e) = res {
                return Poll::Ready(Err(e));
            }
            if let LazyStreamState::Streaming(tls) = &mut self.state {
                return Pin::new(tls).poll_write(cx, buf);
            }
        }
        Poll::Pending
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.state {
            LazyStreamState::Handshaking(_) => Poll::Ready(Ok(())),
            LazyStreamState::Streaming(tls) => Pin::new(tls).poll_flush(cx),
            LazyStreamState::Broken => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.state {
            LazyStreamState::Handshaking(_) | LazyStreamState::Broken => Poll::Ready(Ok(())),
            LazyStreamState::Streaming(tls) => Pin::new(tls).poll_shutdown(cx),
        }
    }
}

struct MtlsTcpListener {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
}

impl axum::serve::Listener for MtlsTcpListener {
    type Io = LazyHandshakeStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.tcp.accept().await {
                Ok((stream, addr)) => {
                    return (LazyHandshakeStream::new(self.acceptor.accept(stream)), addr);
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}
