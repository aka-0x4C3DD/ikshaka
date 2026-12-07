#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{TimeDelta, Utc};
use ikshaka_bus::{BusConfig, PriorityEventBus};
use ikshaka_core::{
    BusPayload, BusPriority, EventBus, QualityFlag, Severity, SourceKind, TelemetrySource,
};
use ikshaka_ingest::otlp::{OtlpConfig, OtlpSource, OtlpTlsConfig};
use ikshaka_ingest::rate_limit::{RateLimitConfig, SourceRateLimiter};
use ikshaka_ingest::tls::{
    LoopbackMtlsPki, build_mtls_client_config, build_tls_connector, tonic_client_mtls_config,
};
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::logs::v1::logs_service_client::LogsServiceClient;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::collector::metrics::v1::metrics_service_client::MetricsServiceClient;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::trace_service_client::TraceServiceClient;
use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue, any_value};
use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs, SeverityNumber};
use opentelemetry_proto::tonic::metrics::v1::{
    Gauge, Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics, metric, number_data_point,
};
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::{
    ResourceSpans, ScopeSpans, Span, Status as SpanStatus,
};
use prost::Message;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tonic::Code;
use uuid::Uuid;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn kv(key: &str, val: &str) -> KeyValue {
    KeyValue {
        key: key.to_owned(),
        value: Some(AnyValue {
            value: Some(any_value::Value::StringValue(val.to_owned())),
        }),
        key_strindex: 0,
    }
}

fn kv_int(key: &str, val: i64) -> KeyValue {
    KeyValue {
        key: key.to_owned(),
        value: Some(AnyValue {
            value: Some(any_value::Value::IntValue(val)),
        }),
        key_strindex: 0,
    }
}

fn make_log_request(
    ts_nanos: u64,
    severity_number: SeverityNumber,
    severity_text: &str,
    trace_id: Vec<u8>,
    span_id: Vec<u8>,
    count: usize,
) -> ExportLogsServiceRequest {
    let mut records = Vec::with_capacity(count);
    for idx in 0..count {
        records.push(LogRecord {
            time_unix_nano: ts_nanos,
            observed_time_unix_nano: ts_nanos,
            severity_number: severity_number as i32,
            severity_text: severity_text.to_owned(),
            body: Some(AnyValue {
                value: Some(any_value::Value::StringValue(format!(
                    "otlp log record #{idx}"
                ))),
            }),
            attributes: vec![
                kv("source.address", "10.42.0.50"),
                kv_int("source.port", 54321),
                kv("destination.address", "198.51.100.42"),
                kv_int("destination.port", 443),
                kv("network.transport", "tcp"),
                kv("user.name", "svc_otlp"),
                kv("mitre.technique", "T1071.001"),
            ],
            dropped_attributes_count: 0,
            flags: 1,
            trace_id: trace_id.clone(),
            span_id: span_id.clone(),
            event_name: "security.network.connection".to_owned(),
        });
    }
    ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: Some(Resource {
                attributes: vec![kv("host.name", "otel-edge-01")],
                dropped_attributes_count: 0,
                entity_refs: Vec::new(),
            }),
            scope_logs: vec![ScopeLogs {
                scope: None,
                log_records: records,
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        }],
    }
}

fn make_trace_request(
    ts_nanos: u64,
    trace_id: Vec<u8>,
    span_id: Vec<u8>,
) -> ExportTraceServiceRequest {
    ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: Some(Resource {
                attributes: vec![kv("host.name", "otel-api-02")],
                dropped_attributes_count: 0,
                entity_refs: Vec::new(),
            }),
            scope_spans: vec![ScopeSpans {
                scope: None,
                spans: vec![Span {
                    trace_id,
                    span_id,
                    trace_state: String::new(),
                    parent_span_id: Vec::new(),
                    flags: 1,
                    name: "suspicious_exec".to_owned(),
                    kind: 2,
                    start_time_unix_nano: ts_nanos,
                    end_time_unix_nano: ts_nanos + 1_000_000,
                    attributes: vec![
                        kv("severity", "high"),
                        kv_int("process.pid", 7711),
                        kv("process.executable.path", "/usr/bin/python3"),
                        kv("process.command_line", "python3 -c 'import socket'"),
                    ],
                    dropped_attributes_count: 0,
                    events: Vec::new(),
                    dropped_events_count: 0,
                    links: Vec::new(),
                    dropped_links_count: 0,
                    status: Some(SpanStatus {
                        message: "blocked".to_owned(),
                        code: 2,
                    }),
                }],
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        }],
    }
}

fn make_metrics_request(ts_nanos: u64) -> ExportMetricsServiceRequest {
    ExportMetricsServiceRequest {
        resource_metrics: vec![ResourceMetrics {
            resource: Some(Resource {
                attributes: vec![kv("host.name", "otel-sensor-03")],
                dropped_attributes_count: 0,
                entity_refs: Vec::new(),
            }),
            scope_metrics: vec![ScopeMetrics {
                scope: None,
                metrics: vec![Metric {
                    name: "ikshaka.sensor.drops".to_owned(),
                    description: "dropped packet counter".to_owned(),
                    unit: "1".to_owned(),
                    metadata: Vec::new(),
                    data: Some(metric::Data::Gauge(Gauge {
                        data_points: vec![NumberDataPoint {
                            attributes: vec![kv("severity", "low")],
                            start_time_unix_nano: ts_nanos,
                            time_unix_nano: ts_nanos,
                            exemplars: Vec::new(),
                            flags: 0,
                            value: Some(number_data_point::Value::AsInt(42)),
                        }],
                    })),
                }],
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        }],
    }
}

async fn post_http_protobuf(
    addr: SocketAddr,
    path: &str,
    body: &[u8],
    tls: Option<(&[u8], &[u8], &[u8])>,
) -> std::io::Result<u16> {
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-protobuf\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut raw_resp = Vec::new();
    let tcp = TcpStream::connect(addr).await?;
    if let Some((cert, key, ca)) = tls {
        let cfg = build_mtls_client_config(cert, key, ca)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let connector = build_tls_connector(cfg);
        let server_name = rustls_pki_types::ServerName::try_from("localhost").expect("server name");
        let mut tls_stream = connector.connect(server_name, tcp).await?;
        tls_stream.write_all(req.as_bytes()).await?;
        tls_stream.write_all(body).await?;
        tls_stream.flush().await?;
        tls_stream.read_to_end(&mut raw_resp).await?;
    } else {
        let mut tcp = tcp;
        tcp.write_all(req.as_bytes()).await?;
        tcp.write_all(body).await?;
        tcp.flush().await?;
        tcp.read_to_end(&mut raw_resp).await?;
    }
    let header_str = String::from_utf8_lossy(&raw_resp);
    let status_line = header_str
        .lines()
        .next()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "empty HTTP resp"))?;
    let code_str = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad status line"))?;
    code_str
        .parse::<u16>()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

#[tokio::test]
async fn otlp_grpc_and_http_normalize_logs_traces_metrics_and_clock_skew() {
    let pki = LoopbackMtlsPki::generate("ikshaka-ing03-mtls").expect("pki");
    let cfg = OtlpConfig {
        grpc_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        http_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        source_instance: "otlp-mtls-01".to_owned(),
        tenant_scope: "soc-dmz".to_owned(),
        max_frame_bytes: 512 * 1024,
        tls: Some(OtlpTlsConfig {
            server_cert_pem: pki.server_cert_pem.as_bytes().to_vec(),
            server_key_pem: pki.server_key_pem.as_bytes().to_vec(),
            client_ca_pem: pki.ca_cert_pem.as_bytes().to_vec(),
        }),
        ..OtlpConfig::default()
    };

    let src = OtlpSource::new(cfg);
    let (grpc_addr, http_addr) = src.start().await.expect("start mTLS OTLP endpoints");
    assert!(src.health_status().await.expect("healthy"));

    // Untrusted mTLS rejected on HTTP & gRPC
    let bad_http = post_http_protobuf(
        http_addr,
        "/v1/logs",
        &make_log_request(
            1_796_668_200_000_000_000,
            SeverityNumber::Info,
            "info",
            vec![1u8; 16],
            vec![2u8; 8],
            1,
        )
        .encode_to_vec(),
        Some((
            pki.untrusted_client_cert_pem.as_bytes(),
            pki.untrusted_client_key_pem.as_bytes(),
            pki.ca_cert_pem.as_bytes(),
        )),
    )
    .await;
    assert!(bad_http.is_err(), "untrusted OTLP/HTTP mTLS must fail");

    let bad_grpc_tls = tonic_client_mtls_config(
        pki.untrusted_client_cert_pem.as_bytes(),
        pki.untrusted_client_key_pem.as_bytes(),
        pki.ca_cert_pem.as_bytes(),
        "localhost",
    );
    if let Ok(ch) =
        tonic::transport::Endpoint::from_shared(format!("https://127.0.0.1:{}", grpc_addr.port()))
            .expect("uri")
            .tls_config(bad_grpc_tls)
            .expect("tls")
            .connect()
            .await
    {
        let mut bad_client = LogsServiceClient::new(ch);
        assert!(
            bad_client
                .export(make_log_request(
                    1_796_668_200_000_000_000,
                    SeverityNumber::Info,
                    "info",
                    vec![1u8; 16],
                    vec![2u8; 8],
                    1,
                ))
                .await
                .is_err()
        );
    }

    // Trusted gRPC Logs + Traces + Metrics
    let good_tls = tonic_client_mtls_config(
        pki.ro_client_cert_pem.as_bytes(),
        pki.ro_client_key_pem.as_bytes(),
        pki.ca_cert_pem.as_bytes(),
        "localhost",
    );
    let channel =
        tonic::transport::Endpoint::from_shared(format!("https://127.0.0.1:{}", grpc_addr.port()))
            .expect("uri")
            .tls_config(good_tls)
            .expect("tls")
            .connect()
            .await
            .expect("trusted OTLP gRPC connect");

    let trace_id = vec![0xab; 16];
    let span_id = vec![0xcd; 8];
    let skewed_nanos = u64::try_from(
        (Utc::now() - TimeDelta::seconds(15))
            .timestamp_nanos_opt()
            .unwrap(),
    )
    .expect("nanos");
    let fresh_nanos = u64::try_from(Utc::now().timestamp_nanos_opt().unwrap()).expect("nanos");

    let mut logs_client = LogsServiceClient::new(channel.clone());
    logs_client
        .export(make_log_request(
            skewed_nanos,
            SeverityNumber::Fatal,
            "critical",
            trace_id.clone(),
            span_id.clone(),
            1,
        ))
        .await
        .expect("gRPC export logs");

    let mut trace_client = TraceServiceClient::new(channel.clone());
    trace_client
        .export(make_trace_request(
            fresh_nanos,
            trace_id.clone(),
            span_id.clone(),
        ))
        .await
        .expect("gRPC export traces");

    let mut metrics_client = MetricsServiceClient::new(channel);
    metrics_client
        .export(make_metrics_request(fresh_nanos))
        .await
        .expect("gRPC export metrics");

    // Trusted OTLP/HTTP mTLS Logs + Traces + Metrics
    for (path, bytes) in [
        (
            "/v1/logs",
            make_log_request(
                fresh_nanos,
                SeverityNumber::Warn,
                "medium",
                trace_id.clone(),
                span_id.clone(),
                1,
            )
            .encode_to_vec(),
        ),
        (
            "/v1/traces",
            make_trace_request(fresh_nanos, trace_id, span_id).encode_to_vec(),
        ),
        (
            "/v1/metrics",
            make_metrics_request(fresh_nanos).encode_to_vec(),
        ),
    ] {
        let code = post_http_protobuf(
            http_addr,
            path,
            &bytes,
            Some((
                pki.ro_client_cert_pem.as_bytes(),
                pki.ro_client_key_pem.as_bytes(),
                pki.ca_cert_pem.as_bytes(),
            )),
        )
        .await
        .expect("trusted HTTP OTLP post");
        assert_eq!(code, 200, "OTLP/HTTP {path} should return 200");
    }

    let events = src.poll_batch(16).await.expect("poll normalized events");
    assert_eq!(events.len(), 6);

    for ev in &events {
        assert_eq!(ev.source_kind, SourceKind::Otel);
        assert_eq!(ev.tenant_scope, "soc-dmz");
        ev.verify_integrity().expect("envelope integrity valid");
    }

    let skewed_log = &events[0];
    assert_eq!(skewed_log.severity, Severity::Critical);
    assert_eq!(skewed_log.trace_id.as_deref(), Some(&"ab".repeat(16)[..]));
    assert_eq!(skewed_log.span_id.as_deref(), Some(&"cd".repeat(8)[..]));
    assert_eq!(skewed_log.quality_flags, vec![QualityFlag::ClockSkewWarn]);
    assert!(skewed_log.network_tuple.is_some());
    assert_eq!(skewed_log.mitre_tactics, vec!["T1071.001".to_owned()]);

    let span_ev = &events[1];
    assert_eq!(span_ev.severity, Severity::High);
    assert!(span_ev.process_ctx.is_some());

    // Oversized HTTP payload returns 413 Payload Too Large
    let oversized = vec![0u8; 600 * 1024];
    let oversized_code = post_http_protobuf(
        http_addr,
        "/v1/logs",
        &oversized,
        Some((
            pki.ro_client_cert_pem.as_bytes(),
            pki.ro_client_key_pem.as_bytes(),
            pki.ca_cert_pem.as_bytes(),
        )),
    )
    .await
    .expect("oversized http status");
    assert_eq!(oversized_code, 413);

    src.shutdown().await;
    assert!(!src.health_status().await.expect("stopped"));
}

#[tokio::test]
async fn otlp_ing03_backpressure_saturates_bus_sheds_p2_and_preserves_all_p0() {
    let dir = TempDirGuard::new("ikshaka-ing03-bp");
    let bus = Arc::new(
        PriorityEventBus::open(
            BusConfig::with_channel_capacity(256),
            dir.path().join("bus.redb"),
        )
        .expect("open bus"),
    );
    let limiter = Arc::new(
        SourceRateLimiter::new(RateLimitConfig {
            capacity: 512,
            refill_per_sec: 1.0,
            max_frame_bytes: 4 * 1024 * 1024,
            max_line_bytes: 256 * 1024,
            max_tracked_sources: 32,
        })
        .expect("limiter"),
    );

    let cfg = OtlpConfig {
        grpc_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        http_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        source_instance: "otlp-ing03-01".to_owned(),
        tenant_scope: "prod".to_owned(),
        max_frame_bytes: 4 * 1024 * 1024,
        ..OtlpConfig::default()
    };

    let src = OtlpSource::new(cfg)
        .with_priority_bus(bus.clone())
        .with_rate_limiter(limiter);
    let (grpc_addr, http_addr) = src.start().await.expect("start plaintext OTLP");

    let channel =
        tonic::transport::Endpoint::from_shared(format!("http://127.0.0.1:{}", grpc_addr.port()))
            .expect("uri")
            .connect()
            .await
            .expect("connect plaintext gRPC");
    let mut logs_client = LogsServiceClient::new(channel);

    let fresh_nanos = u64::try_from(Utc::now().timestamp_nanos_opt().unwrap()).expect("nanos");
    let info_trace = vec![0x11; 16];
    let info_span = vec![0x22; 8];
    let crit_trace = vec![0x99; 16];
    let crit_span = vec![0x88; 8];

    // Interleave 10,000 Info (P2) records + 50 Critical (P0) alerts across HTTP and gRPC
    // 50 rounds * (100 gRPC info + 100 HTTP info + 1 critical alert alternating HTTP/gRPC)
    let mut saw_http_429 = false;
    let mut saw_grpc_resource_exhausted = false;

    for round in 0..50usize {
        let grpc_info_req = make_log_request(
            fresh_nanos,
            SeverityNumber::Info,
            "info",
            info_trace.clone(),
            info_span.clone(),
            100,
        );
        match logs_client.export(grpc_info_req).await {
            Ok(_) => {}
            Err(status) if status.code() == Code::ResourceExhausted => {
                saw_grpc_resource_exhausted = true;
            }
            Err(other) => panic!("unexpected gRPC status on P2 burst: {other:?}"),
        }

        let http_info_bytes = make_log_request(
            fresh_nanos,
            SeverityNumber::Info,
            "info",
            info_trace.clone(),
            info_span.clone(),
            100,
        )
        .encode_to_vec();
        let http_status = post_http_protobuf(http_addr, "/v1/logs", &http_info_bytes, None)
            .await
            .expect("http post info");
        match http_status {
            200 => {}
            429 => saw_http_429 = true,
            other => panic!("unexpected HTTP status on P2 burst: {other}"),
        }

        let crit_req = make_log_request(
            fresh_nanos,
            SeverityNumber::Fatal,
            "critical",
            crit_trace.clone(),
            crit_span.clone(),
            1,
        );
        if round % 2 == 0 {
            logs_client
                .export(crit_req)
                .await
                .expect("P0 critical alert via gRPC must never be shed");
        } else {
            let code = post_http_protobuf(http_addr, "/v1/logs", &crit_req.encode_to_vec(), None)
                .await
                .expect("http post P0");
            assert_eq!(code, 200, "P0 critical alert via HTTP must return 200");
        }
    }

    assert!(
        saw_http_429,
        "OTLP/HTTP must return 429 Too Many Requests when saturated"
    );
    assert!(
        saw_grpc_resource_exhausted,
        "OTLP gRPC must return RESOURCE_EXHAUSTED when saturated"
    );
    assert!(
        src.shed_count() > 9_000,
        "expected >9000 P2 records shed, got {}",
        src.shed_count()
    );

    // Verify 50/50 (100%) P0 critical alerts persisted durably in redb
    let durable_p0 = bus.durable_p0_records().expect("durable_p0_records");
    assert_eq!(
        durable_p0.len(),
        50,
        "all 50/50 P0 critical alerts must be persisted in redb"
    );

    let mut received_p0 = 0usize;
    let mut saw_telemetry_shed = false;
    for _ in 0..500 {
        let depths = bus.queue_depths();
        if depths.p0_ram == 0
            && depths.p0_overflow == 0
            && depths.p1_ram == 0
            && depths.p1_spill == 0
            && depths.p2_ram == 0
        {
            break;
        }
        let msg = bus.recv().await.expect("bus recv").expect("bus msg");
        match msg.payload {
            BusPayload::Event(ev) if ev.severity == Severity::Critical => {
                assert_eq!(msg.priority, BusPriority::P0);
                assert_eq!(ev.trace_id.as_deref(), Some(&"99".repeat(16)[..]));
                received_p0 += 1;
            }
            BusPayload::TelemetryShed { dropped_count, .. } => {
                assert!(dropped_count > 0);
                saw_telemetry_shed = true;
            }
            _ => {}
        }
    }
    assert_eq!(received_p0, 50, "50/50 P0 alerts delivered from bus");
    assert!(
        saw_telemetry_shed,
        "TelemetryShed must be emitted on P2 drops"
    );

    src.shutdown().await;
}

#[tokio::test]
async fn otlp_high_watermark_and_mixed_batch_shed_p2_without_dropping_p0() {
    let dir = TempDirGuard::new("ikshaka-ing03-wm");
    let bus = Arc::new(
        PriorityEventBus::open(
            BusConfig::with_channel_capacity(32),
            dir.path().join("bus.redb"),
        )
        .expect("open bus"),
    );

    let cfg = OtlpConfig {
        grpc_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        http_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        source_instance: "otlp-wm-01".to_owned(),
        tenant_scope: "prod".to_owned(),
        max_frame_bytes: 1024 * 1024,
        p2_high_watermark: Some(8),
        ..OtlpConfig::default()
    };
    let src = OtlpSource::new(cfg).with_priority_bus(bus.clone());
    let (grpc_addr, http_addr) = src.start().await.expect("start wm OTLP");

    let fresh_nanos = u64::try_from(Utc::now().timestamp_nanos_opt().unwrap()).expect("nanos");
    // Fill up to watermark (8 P2 records)
    let fill_bytes = make_log_request(
        fresh_nanos,
        SeverityNumber::Info,
        "info",
        vec![0x01; 16],
        vec![0x02; 8],
        8,
    )
    .encode_to_vec();
    assert_eq!(
        post_http_protobuf(http_addr, "/v1/logs", &fill_bytes, None)
            .await
            .expect("fill post"),
        200
    );

    // Send a mixed batch (4 Info P2 + 2 Critical P0) over HTTP while at watermark:
    // HTTP returns 429 for P2 backpressure while both P0 alerts MUST still persist!
    let mut mixed_req = make_log_request(
        fresh_nanos,
        SeverityNumber::Info,
        "info",
        vec![0x03; 16],
        vec![0x04; 8],
        4,
    );
    let mut crit_req = make_log_request(
        fresh_nanos,
        SeverityNumber::Fatal,
        "critical",
        vec![0xfe; 16],
        vec![0xef; 8],
        2,
    );
    mixed_req.resource_logs[0].scope_logs[0]
        .log_records
        .append(&mut crit_req.resource_logs[0].scope_logs[0].log_records);
    assert_eq!(
        post_http_protobuf(http_addr, "/v1/logs", &mixed_req.encode_to_vec(), None)
            .await
            .expect("mixed post"),
        429
    );

    // Same mixed batch via gRPC returns RESOURCE_EXHAUSTED while persisting the 2 P0 alerts!
    let channel =
        tonic::transport::Endpoint::from_shared(format!("http://127.0.0.1:{}", grpc_addr.port()))
            .expect("uri")
            .connect()
            .await
            .expect("connect");
    let mut logs_client = LogsServiceClient::new(channel);
    let err = logs_client
        .export(mixed_req)
        .await
        .expect_err("mixed gRPC export triggers RESOURCE_EXHAUSTED");
    assert_eq!(err.code(), Code::ResourceExhausted);
    assert_eq!(src.shed_count(), 8);
    assert_eq!(bus.durable_p0_records().expect("p0").len(), 4);

    src.shutdown().await;
}
