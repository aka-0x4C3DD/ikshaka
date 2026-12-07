use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};

use axum::Router;
use axum::http::StatusCode;
use axum::routing::post;
use ikshaka_core::{BoxFuture, CoreError, EventEnvelope, SourceKind, TelemetrySource};
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use tokio::sync::Mutex;

use crate::error::IngestError;

/// Configuration for the embedded Rust OTLP gRPC (`:4317`) and OTLP/HTTP (`:4318`) collector.
#[derive(Debug, Clone)]
pub struct OtlpConfig {
    pub grpc_addr: SocketAddr,
    pub http_addr: SocketAddr,
    pub source_instance: String,
    pub tenant_scope: String,
    pub max_frame_bytes: usize,
}

impl Default for OtlpConfig {
    fn default() -> Self {
        Self {
            grpc_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4317),
            http_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4318),
            source_instance: "otlp-collector-01".to_owned(),
            tenant_scope: "default".to_owned(),
            max_frame_bytes: 4 * 1024 * 1024,
        }
    }
}

impl OtlpConfig {
    /// Validates non-empty instance name and positive payload cap.
    pub fn validate(&self) -> Result<(), IngestError> {
        if self.source_instance.trim().is_empty() {
            return Err(IngestError::Validation {
                field: "source_instance".to_owned(),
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
}

/// Counts incoming OTLP resource log/span/metric batches (used by Wave 2 OTLP adapter).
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

/// Embedded OTLP gRPC & HTTP `TelemetrySource` collector.
pub struct OtlpSource {
    config: OtlpConfig,
    buffer: Mutex<VecDeque<EventEnvelope>>,
    healthy: AtomicBool,
}

impl OtlpSource {
    /// Creates a new disconnected `OtlpSource`.
    pub fn new(config: OtlpConfig) -> Self {
        Self {
            config,
            buffer: Mutex::new(VecDeque::new()),
            healthy: AtomicBool::new(false),
        }
    }

    /// Returns the OTLP collector configuration.
    pub fn config(&self) -> &OtlpConfig {
        &self.config
    }

    /// Builds the `/v1/{logs,traces,metrics}` HTTP router shell wired for Wave 2 activation.
    pub fn http_router(&self) -> Router {
        Router::new()
            .route(
                "/v1/logs",
                post(|| async { StatusCode::SERVICE_UNAVAILABLE }),
            )
            .route(
                "/v1/traces",
                post(|| async { StatusCode::SERVICE_UNAVAILABLE }),
            )
            .route(
                "/v1/metrics",
                post(|| async { StatusCode::SERVICE_UNAVAILABLE }),
            )
    }
}

impl TelemetrySource for OtlpSource {
    fn source_kind(&self) -> SourceKind {
        SourceKind::Otel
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
                    "OTLP collector listener is not started".to_owned(),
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
