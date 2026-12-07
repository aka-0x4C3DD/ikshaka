use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{TimeDelta, TimeZone, Utc};
use ikshaka_bus::{BusConfig, PriorityEventBus};
use ikshaka_core::{
    ArtifactVault, BusPayload, BusPriority, ContainmentActuator, ContainmentIntent, CoreError,
    EntityKind, EntityRef, EventBus, NetworkTuple, ProcessContext, QualityFlag, RedactionState,
    Severity, SourceKind, TelemetrySource,
};
use ikshaka_ingest::IngestError;
use ikshaka_ingest::declarative::{
    ConnectorProfile, DeclarativeMapper, DeclarativeSource, verify_hmac_sha256_signature,
};
use ikshaka_ingest::normalize::{
    EntityExtractionInput, IngestDispatcher, NormalizationInput, normalize_event,
    normalize_mitre_tactics, severity_to_bus_priority,
};
use ikshaka_ingest::otlp::{OtlpConfig, OtlpSource};
use ikshaka_ingest::pcap_util::{
    PcapPacket, TcpFlags, build_ethernet_ipv4_tcp_segment, build_ethernet_ipv4_udp_dns_query,
    parse_pcap_bytes, verify_packet_checksums, write_pcap_bytes,
};
use ikshaka_ingest::rate_limit::{
    RateDecision, RateLimitConfig, SourceRateLimiter, check_frame_bytes, check_line_bytes,
    emit_telemetry_shed_if_needed,
};
use ikshaka_ingest::suricata::{SuricataConfig, SuricataSocketActuator, SuricataSource};
use ikshaka_ingest::tls::{
    LoopbackMtlsPki, build_mtls_client_config, build_mtls_server_config, build_tls_acceptor,
    build_tls_connector, load_certs_from_pem, load_private_key_from_pem, tonic_client_mtls_config,
    tonic_server_mtls_config,
};
use ikshaka_ingest::velociraptor::{
    VelociraptorActuator, VelociraptorConfig, VelociraptorSource, proto,
};
use ikshaka_ingest::zeek::{ZeekConfig, ZeekSource};
use ikshaka_storage::{FsArtifactVault, VaultConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tonic::{Request, Response, Status};
use uuid::{Uuid, Version};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::now_v7()));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn normalize_mitre_and_priority_mapping() {
    let tactics = normalize_mitre_tactics(&[
        "Command and Control".to_owned(),
        "mitre_command_and_control".to_owned(),
        "TA0011".to_owned(),
        "TA0001".to_owned(),
        "t1059.001".to_owned(),
        "   ".to_owned(),
    ]);
    assert_eq!(
        tactics,
        vec![
            "command-and-control".to_owned(),
            "initial-access".to_owned(),
            "T1059.001".to_owned(),
        ]
    );

    assert_eq!(
        severity_to_bus_priority(Severity::Critical),
        BusPriority::P0
    );
    assert_eq!(severity_to_bus_priority(Severity::High), BusPriority::P0);
    assert_eq!(severity_to_bus_priority(Severity::Medium), BusPriority::P1);
    assert_eq!(severity_to_bus_priority(Severity::Low), BusPriority::P2);
    assert_eq!(severity_to_bus_priority(Severity::Info), BusPriority::P2);
}

#[test]
fn normalize_enforces_clock_skew_boundary_and_entity_dedup() {
    let base = Utc.with_ymd_and_hms(2026, 12, 7, 18, 30, 0).unwrap();

    let boundary_ok = normalize_event(NormalizationInput {
        ingest_ts: base,
        source_ts: base - TimeDelta::seconds(5),
        source_kind: SourceKind::Zeek,
        source_instance: "zeek-dmz-01".to_owned(),
        host_id: Some("edge-gw-01".to_owned()),
        tenant_scope: "dmz".to_owned(),
        severity: Severity::Medium,
        confidence: 0.88,
        network_tuple: Some(NetworkTuple {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 42, 0, 15)),
            src_port: 49152,
            dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)),
            dst_port: 443,
            proto: "tcp".to_owned(),
            flow_id: Some("flow-1".to_owned()),
        }),
        process_ctx: Some(ProcessContext {
            pid: 4812,
            ppid: Some(1),
            exe: "/usr/bin/curl".to_owned(),
            cmdline: Some("curl https://c2.badactor.invalid".to_owned()),
            uid: Some(1000),
            sha256: Some(
                "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855".to_owned(),
            ),
        }),
        mitre_tactics: vec!["TA0011".to_owned(), "Command and Control".to_owned()],
        extraction: EntityExtractionInput {
            domains: vec![
                "C2.BADACTOR.INVALID.".to_owned(),
                "c2.badactor.invalid".to_owned(),
            ],
            users: vec!["svc_api".to_owned(), "svc_api".to_owned()],
            rule_ids: vec!["ET-C2-001".to_owned()],
            file_hashes: vec!["not-a-valid-sha256".to_owned()],
            extra_entities: vec![EntityRef {
                kind: EntityKind::Host,
                id: "edge-gw-01".to_owned(),
                label: "edge-gw-01".to_owned(),
                attributes: BTreeMap::new(),
            }],
        },
        raw_ref: None,
        trace_id: None,
        span_id: None,
        redaction_state: RedactionState::RawLocal,
    })
    .expect("5s delta normalizes cleanly");

    assert_eq!(boundary_ok.schema_version, 1);
    assert_eq!(boundary_ok.event_id.get_version(), Some(Version::SortRand));
    assert!(boundary_ok.quality_flags.is_empty());
    boundary_ok.verify_integrity().expect("integrity valid");
    assert_eq!(boundary_ok.mitre_tactics, vec!["command-and-control"]);

    let host_count = boundary_ok
        .entities
        .iter()
        .filter(|e| e.kind == EntityKind::Host && e.id == "edge-gw-01")
        .count();
    assert_eq!(host_count, 1, "host entity deduplicated");
    assert!(
        boundary_ok
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Domain && e.id == "c2.badactor.invalid")
    );
    assert!(
        !boundary_ok
            .entities
            .iter()
            .any(|e| e.id == "not-a-valid-sha256"),
        "malformed hash ignored"
    );

    let skewed = normalize_event(NormalizationInput {
        ingest_ts: base,
        source_ts: base + TimeDelta::seconds(12),
        source_kind: SourceKind::Suricata,
        source_instance: "suricata-01".to_owned(),
        host_id: None,
        tenant_scope: "dmz".to_owned(),
        severity: Severity::High,
        confidence: 0.95,
        network_tuple: None,
        process_ctx: None,
        mitre_tactics: Vec::new(),
        extraction: EntityExtractionInput::default(),
        raw_ref: None,
        trace_id: None,
        span_id: None,
        redaction_state: RedactionState::RawLocal,
    })
    .expect("12s skewed event preserved with warning");

    assert_eq!(skewed.source_ts, base + TimeDelta::seconds(12));
    assert_eq!(skewed.quality_flags, vec![QualityFlag::ClockSkewWarn]);
    skewed.verify_integrity().expect("skewed integrity valid");
}

#[tokio::test]
async fn dispatcher_persists_raw_vault_and_publishes_to_bus() {
    let dir = TempDirGuard::new("ikshaka-ingest-dispatch");
    let bus = Arc::new(
        PriorityEventBus::open(BusConfig::default(), dir.path().join("bus.redb"))
            .expect("open bus"),
    );
    let vault = Arc::new(
        FsArtifactVault::open(VaultConfig::new(dir.path().join("vault"), 1024 * 1024))
            .expect("open vault"),
    );

    let dispatcher = IngestDispatcher::new(bus.clone(), Some(vault.clone()));
    let now = Utc::now();
    let raw_payload = br#"{"event_type":"alert","alert":{"severity":1,"signature":"C2 HTTP"}}"#;

    let env = dispatcher
        .dispatch(
            NormalizationInput {
                ingest_ts: now,
                source_ts: now - TimeDelta::seconds(12),
                source_kind: SourceKind::Suricata,
                source_instance: "suricata-dmz-01".to_owned(),
                host_id: Some("sensor-01".to_owned()),
                tenant_scope: "dmz".to_owned(),
                severity: Severity::Critical,
                confidence: 0.99,
                network_tuple: None,
                process_ctx: None,
                mitre_tactics: vec!["command-and-control".to_owned()],
                extraction: EntityExtractionInput::default(),
                raw_ref: None,
                trace_id: None,
                span_id: None,
                redaction_state: RedactionState::RawLocal,
            },
            Some(raw_payload),
        )
        .await
        .expect("dispatch succeeds");

    let raw_ref = env.raw_ref.clone().expect("raw_ref stored in vault");
    assert_eq!(
        vault.load(&raw_ref).await.expect("load vaulted blob"),
        raw_payload
    );
    assert_eq!(env.quality_flags, vec![QualityFlag::ClockSkewWarn]);

    let bus_msg = bus.recv().await.expect("bus recv").expect("some message");
    assert_eq!(bus_msg.priority, BusPriority::P0);
    match bus_msg.payload {
        BusPayload::Event(received) => {
            assert_eq!(received.event_id, env.event_id);
            assert_eq!(received.raw_ref, Some(raw_ref));
        }
        other => panic!("unexpected bus payload: {other:?}"),
    }
}

#[tokio::test]
async fn tls_loopback_mtls_accepts_trusted_and_rejects_untrusted() {
    let pki = LoopbackMtlsPki::generate("ikshaka-test").expect("generate ephemeral mTLS PKI");

    let certs = load_certs_from_pem(pki.server_cert_pem.as_bytes()).expect("parse server cert");
    assert_eq!(certs.len(), 1);
    let _key = load_private_key_from_pem(pki.server_key_pem.as_bytes()).expect("parse server key");

    let server_cfg = build_mtls_server_config(
        pki.server_cert_pem.as_bytes(),
        pki.server_key_pem.as_bytes(),
        pki.ca_cert_pem.as_bytes(),
    )
    .expect("build server config");
    let acceptor = build_tls_acceptor(server_cfg);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("local addr");

    let server_task = tokio::spawn(async move {
        // Connection 1: trusted client
        let (stream, _) = listener.accept().await.expect("accept 1");
        let mut tls_stream = acceptor.accept(stream).await.expect("trusted mTLS ok");
        let mut buf = [0u8; 4];
        tls_stream.read_exact(&mut buf).await.expect("read ping");
        assert_eq!(&buf, b"ping");
        tls_stream.write_all(b"pong").await.expect("write pong");
        tls_stream.shutdown().await.expect("shutdown");

        // Connection 2: untrusted client must fail handshake
        let (stream2, _) = listener.accept().await.expect("accept 2");
        assert!(
            acceptor.accept(stream2).await.is_err(),
            "untrusted client cert must be rejected"
        );
    });

    // Trusted client succeeds
    let client_cfg = build_mtls_client_config(
        pki.ro_client_cert_pem.as_bytes(),
        pki.ro_client_key_pem.as_bytes(),
        pki.ca_cert_pem.as_bytes(),
    )
    .expect("trusted client config");
    let connector = build_tls_connector(client_cfg);
    let tcp = TcpStream::connect(addr).await.expect("connect 1");
    let server_name = rustls_pki_types::ServerName::try_from("localhost").expect("server name");
    let mut tls = connector
        .connect(server_name.clone(), tcp)
        .await
        .expect("trusted connect");
    tls.write_all(b"ping").await.expect("write ping");
    let mut resp = [0u8; 4];
    tls.read_exact(&mut resp).await.expect("read pong");
    assert_eq!(&resp, b"pong");

    // Untrusted client fails handshake
    let untrusted_cfg = build_mtls_client_config(
        pki.untrusted_client_cert_pem.as_bytes(),
        pki.untrusted_client_key_pem.as_bytes(),
        pki.ca_cert_pem.as_bytes(),
    )
    .expect("untrusted client config");
    let untrusted_connector = build_tls_connector(untrusted_cfg);
    let tcp2 = TcpStream::connect(addr).await.expect("connect 2");
    if let Ok(mut bad_tls) = untrusted_connector.connect(server_name, tcp2).await {
        let mut tmp = [0u8; 4];
        let io_res = bad_tls.read(&mut tmp).await;
        assert!(
            matches!(io_res, Err(_) | Ok(0)),
            "untrusted connection must not receive application data"
        );
    }

    server_task.await.expect("server task clean");
}

struct TestVelociraptorApi;

#[tonic::async_trait]
impl proto::api_server::Api for TestVelociraptorApi {
    type QueryStream = tokio_stream::wrappers::ReceiverStream<Result<proto::VqlResponse, Status>>;

    async fn query(
        &self,
        _request: Request<proto::VqlCollectorArgs>,
    ) -> Result<Response<Self::QueryStream>, Status> {
        let (_tx, rx) = tokio::sync::mpsc::channel(1);
        Ok(Response::new(tokio_stream::wrappers::ReceiverStream::new(
            rx,
        )))
    }

    async fn create_hunt(
        &self,
        _request: Request<proto::CreateHuntRequest>,
    ) -> Result<Response<proto::CreateHuntResponse>, Status> {
        Err(Status::permission_denied("read-only test"))
    }

    async fn modify_hunt(
        &self,
        _request: Request<proto::ModifyHuntRequest>,
    ) -> Result<Response<proto::ModifyHuntResponse>, Status> {
        Err(Status::permission_denied("read-only test"))
    }

    async fn cancel_hunt(
        &self,
        _request: Request<proto::CancelHuntRequest>,
    ) -> Result<Response<proto::CancelHuntResponse>, Status> {
        Err(Status::permission_denied("read-only test"))
    }

    async fn get_hunt(
        &self,
        _request: Request<proto::GetHuntRequest>,
    ) -> Result<Response<proto::GetHuntResponse>, Status> {
        Err(Status::not_found("none"))
    }

    async fn list_clients(
        &self,
        _request: Request<proto::ListClientsRequest>,
    ) -> Result<Response<proto::ListClientsResponse>, Status> {
        Ok(Response::new(proto::ListClientsResponse {
            clients: vec![proto::ClientInfo {
                client_id: "C.1122334455667788".to_owned(),
                hostname: "sensor-host-01".to_owned(),
                os: "linux".to_owned(),
                architecture: "amd64".to_owned(),
                last_seen_at: 1_796_668_200,
                labels: vec!["soc-prod".to_owned()],
            }],
        }))
    }
}

#[tokio::test]
async fn tonic_loopback_mtls_grpc_works_and_rejects_untrusted() {
    let pki = LoopbackMtlsPki::generate("ikshaka-grpc").expect("pki");
    let server_tls = tonic_server_mtls_config(
        pki.server_cert_pem.as_bytes(),
        pki.server_key_pem.as_bytes(),
        pki.ca_cert_pem.as_bytes(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_handle = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .tls_config(server_tls)
            .expect("valid tonic server tls")
            .add_service(proto::api_server::ApiServer::new(TestVelociraptorApi))
            .serve_with_incoming_shutdown(incoming, async {
                let _ = shutdown_rx.await;
            })
            .await
            .expect("tonic server runs");
    });

    let endpoint = format!("https://127.0.0.1:{}", addr.port());
    let good_tls = tonic_client_mtls_config(
        pki.ro_client_cert_pem.as_bytes(),
        pki.ro_client_key_pem.as_bytes(),
        pki.ca_cert_pem.as_bytes(),
        "localhost",
    );
    let channel = tonic::transport::Endpoint::from_shared(endpoint.clone())
        .expect("uri")
        .tls_config(good_tls)
        .expect("client tls")
        .connect()
        .await
        .expect("trusted grpc mTLS connect");
    let mut client = proto::api_client::ApiClient::new(channel);
    let resp = client
        .list_clients(proto::ListClientsRequest {
            search: String::new(),
            offset: 0,
            count: 10,
            org_id: String::new(),
        })
        .await
        .expect("list_clients succeeds")
        .into_inner();
    assert_eq!(resp.clients.len(), 1);
    assert_eq!(resp.clients[0].client_id, "C.1122334455667788");

    // Untrusted client fails TLS
    let bad_tls = tonic_client_mtls_config(
        pki.untrusted_client_cert_pem.as_bytes(),
        pki.untrusted_client_key_pem.as_bytes(),
        pki.ca_cert_pem.as_bytes(),
        "localhost",
    );
    let bad_chan = tonic::transport::Endpoint::from_shared(endpoint)
        .expect("uri")
        .tls_config(bad_tls)
        .expect("bad client tls")
        .connect()
        .await;
    if let Ok(ch) = bad_chan {
        let mut bad_client = proto::api_client::ApiClient::new(ch);
        assert!(
            bad_client
                .list_clients(proto::ListClientsRequest::default())
                .await
                .is_err(),
            "untrusted mTLS client RPC must fail"
        );
    }

    let _ = shutdown_tx.send(());
    srv_handle.await.expect("server stopped");
}

#[tokio::test]
async fn rate_limiter_enforces_frames_buckets_and_ing03_backpressure() {
    assert!(
        RateLimitConfig {
            capacity: 0,
            refill_per_sec: 10.0,
            max_frame_bytes: 1024,
            max_line_bytes: 1024,
            max_tracked_sources: 64,
        }
        .validate()
        .is_err()
    );

    check_frame_bytes(512, 512).expect("exact frame cap allowed");
    let frame_err = check_frame_bytes(513, 512).expect_err("oversized frame rejected");
    assert!(matches!(
        frame_err,
        IngestError::FrameTooLarge { len: 513, max: 512 }
    ));
    assert!(matches!(
        CoreError::from(frame_err),
        CoreError::CapacityExceeded { .. }
    ));
    check_line_bytes(256, 256).expect("exact line cap allowed");
    let line_err = check_line_bytes(257, 256).expect_err("oversized line rejected");
    assert!(matches!(
        line_err,
        IngestError::FrameTooLarge { len: 257, max: 256 }
    ));
    assert!(matches!(
        CoreError::from(line_err),
        CoreError::CapacityExceeded { .. }
    ));

    let limiter = SourceRateLimiter::new(RateLimitConfig {
        capacity: 3,
        refill_per_sec: 10.0,
        max_frame_bytes: 4096,
        max_line_bytes: 1024,
        max_tracked_sources: 64,
    })
    .expect("valid limiter");

    let t0 = Instant::now();
    assert!(matches!(
        limiter.try_acquire_strict_at("src-a", 1, t0),
        RateDecision::Allowed { .. }
    ));
    assert!(matches!(
        limiter.try_acquire_strict_at("src-a", 2, t0),
        RateDecision::Allowed { .. }
    ));
    assert!(matches!(
        limiter.try_acquire_strict_at("src-a", 1, t0),
        RateDecision::Throttled { shed_count: 1, .. }
    ));
    // Independent source B is unaffected
    assert!(matches!(
        limiter.try_acquire_strict_at("src-b", 1, t0),
        RateDecision::Allowed { .. }
    ));
    // Refill after 200ms -> +2 tokens
    let t1 = t0 + Duration::from_millis(200);
    assert!(matches!(
        limiter.try_acquire_strict_at("src-a", 2, t1),
        RateDecision::Allowed { .. }
    ));

    // ING-03 priority backpressure + bus TelemetryShed signal
    let dir = TempDirGuard::new("ikshaka-ingest-ratelimit");
    let bus = Arc::new(
        PriorityEventBus::open(BusConfig::default(), dir.path().join("bus.redb"))
            .expect("open bus"),
    );
    let ing03_limiter = SourceRateLimiter::new(RateLimitConfig {
        capacity: 16,
        refill_per_sec: 1.0,
        max_frame_bytes: 65536,
        max_line_bytes: 16384,
        max_tracked_sources: 64,
    })
    .expect("valid ing03 limiter");

    let mut p0_admitted = 0usize;
    let mut p2_throttled = 0u64;
    for i in 0..1050 {
        if i % 21 == 0 {
            let dec = ing03_limiter.admit_with_priority_at("flood-sensor", BusPriority::P0, 1, t0);
            assert!(
                matches!(
                    dec,
                    RateDecision::Allowed { .. } | RateDecision::P0BypassAllowed { .. }
                ),
                "P0 must never be dropped"
            );
            p0_admitted += 1;
        } else {
            if matches!(
                ing03_limiter.admit_with_priority_at("flood-sensor", BusPriority::P2, 1, t0),
                RateDecision::Throttled { .. }
            ) {
                p2_throttled += 1;
            }
        }
    }
    assert_eq!(p0_admitted, 50);
    assert!(p2_throttled > 900);
    assert_eq!(ing03_limiter.total_shed(), p2_throttled);

    emit_telemetry_shed_if_needed(bus.as_ref(), p2_throttled, "rate_limiter_backpressure")
        .await
        .expect("emit shed");
    let msg = bus.recv().await.expect("recv").expect("shed msg");
    assert!(matches!(
        msg.payload,
        BusPayload::TelemetryShed { dropped_count, .. } if dropped_count == p2_throttled
    ));
}

#[test]
fn pcap_util_builds_valid_checksums_and_fixture_has_skew_scenario() {
    let client_ip = Ipv4Addr::new(10, 42, 0, 15);
    let dns_ip = Ipv4Addr::new(198, 51, 100, 53);
    let c2_ip = Ipv4Addr::new(203, 0, 113, 77);

    let dns_pkt = build_ethernet_ipv4_udp_dns_query(
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
        client_ip,
        dns_ip,
        51001,
        53,
        0x1337,
        "beacon.badactor.invalid",
    )
    .expect("build dns packet");
    verify_packet_checksums(&dns_pkt).expect("dns packet checksums valid");

    let http_pkt = build_ethernet_ipv4_tcp_segment(
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
        client_ip,
        c2_ip,
        49152,
        80,
        1001,
        2001,
        TcpFlags::PSH | TcpFlags::ACK,
        b"GET /api/v1/beacon HTTP/1.1\r\nHost: c2.badactor.invalid\r\n\r\n",
    )
    .expect("build http packet");
    verify_packet_checksums(&http_pkt).expect("http packet checksums valid");

    // Corrupting a payload byte must break L4 checksum verification
    let mut corrupted = http_pkt.clone();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0xFF;
    assert!(verify_packet_checksums(&corrupted).is_err());

    let packets = vec![
        PcapPacket {
            ts_sec: 1_796_668_200,
            ts_usec: 10_000,
            data: dns_pkt,
        },
        PcapPacket {
            ts_sec: 1_796_668_212,
            ts_usec: 20_000,
            data: http_pkt,
        },
    ];
    let pcap_bytes = write_pcap_bytes(&packets).expect("write pcap");
    let parsed = parse_pcap_bytes(&pcap_bytes).expect("parse pcap");
    assert_eq!(parsed, packets);

    // Verify committed PCAP fixture
    let fixture_path = crate_root().join("tests/fixtures/pcaps/c2_beacon_dns_http.pcap");
    let fixture_bytes = fs::read(&fixture_path).expect("read committed c2_beacon_dns_http.pcap");
    let fixture_pkts = parse_pcap_bytes(&fixture_bytes).expect("parse committed pcap");
    assert!(
        fixture_pkts.len() >= 4,
        "fixture must contain DNS + TCP/HTTP handshake/payload"
    );
    for pkt in &fixture_pkts {
        verify_packet_checksums(&pkt.data).expect("committed pcap checksums valid");
    }
    let min_sec = fixture_pkts.iter().map(|p| p.ts_sec).min().unwrap();
    let max_sec = fixture_pkts.iter().map(|p| p.ts_sec).max().unwrap();
    assert!(
        max_sec - min_sec >= 12,
        "committed pcap must contain >= 12s skew span"
    );
}

#[test]
fn declarative_connectors_and_fixtures_normalize_cleanly() {
    let root = crate_root();
    let base_ingest = Utc.with_ymd_and_hms(2026, 12, 7, 18, 30, 0).unwrap();

    for (toml_name, fixture_name, expected_min_events) in [
        ("falco.toml", Some("falco.jsonl"), 3usize),
        ("wazuh.toml", Some("wazuh.jsonl"), 3usize),
        ("osquery.toml", Some("osquery.jsonl"), 2usize),
        ("sysmon.toml", None, 0usize),
    ] {
        let profile = ConnectorProfile::from_toml_file(root.join("connectors").join(toml_name))
            .unwrap_or_else(|e| panic!("load {toml_name}: {e}"));
        let mapper = DeclarativeMapper::new(profile);

        if let Some(fixture) = fixture_name {
            let content = fs::read_to_string(root.join("tests/fixtures/collectors").join(fixture))
                .expect("read collector fixture");
            let mut envelopes = Vec::new();
            for line in content.lines().filter(|l| !l.trim().is_empty()) {
                let env = mapper
                    .normalize_json_line(line, base_ingest)
                    .unwrap_or_else(|e| panic!("normalize {fixture}: {e}"));
                env.verify_integrity().expect("integrity ok");
                envelopes.push(env);
            }
            assert!(envelopes.len() >= expected_min_events);
            assert!(
                envelopes
                    .iter()
                    .any(|e| e.quality_flags.contains(&QualityFlag::ClockSkewWarn)),
                "{fixture} should include a >5s skewed timestamp sample"
            );
        }
    }

    // Verify HMAC-SHA256 webhook signature helper
    use hmac::{Hmac, KeyInit, Mac};
    let secret = b"ikshaka-webhook-secret";
    let body = br#"{"event":"alert"}"#;
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret).expect("hmac key");
    mac.update(body);
    let tag_hex: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    verify_hmac_sha256_signature(secret, body, &format!("sha256={tag_hex}"))
        .expect("valid webhook signature passes");
    assert!(
        verify_hmac_sha256_signature(secret, br#"{"event":"tampered"}"#, &tag_hex).is_err(),
        "tampered payload fails HMAC check"
    );
}

#[tokio::test]
async fn wave2_skeletons_implement_ports_and_fail_closed() {
    let vel_src = VelociraptorSource::new(VelociraptorConfig::default());
    assert_eq!(vel_src.source_kind(), SourceKind::Velociraptor);
    assert!(!vel_src.health_status().await.expect("health bool"));
    assert!(matches!(
        vel_src.poll_batch(10).await,
        Err(CoreError::BackendUnavailable(_))
    ));

    let vel_act = VelociraptorActuator::new(VelociraptorConfig::default());
    let intent = ContainmentIntent {
        intent_id: Uuid::now_v7(),
        actuator_kind: vel_act.actuator_kind(),
        operation_kind: "create_hunt".to_owned(),
        target: "C.0001".to_owned(),
        ttl_secs: Some(300),
        rollback_token: "rb-1".to_owned(),
        parameters: BTreeMap::new(),
        ticket_id: None,
    };
    assert!(matches!(
        vel_act.dry_run_healthcheck(&intent).await,
        Err(CoreError::BackendUnavailable(_))
    ));

    let sur_src = SuricataSource::new(SuricataConfig::default());
    assert_eq!(sur_src.source_kind(), SourceKind::Suricata);
    assert!(matches!(
        sur_src.poll_batch(10).await,
        Err(CoreError::BackendUnavailable(_))
    ));
    let sur_act = SuricataSocketActuator::new("/tmp/nonexistent-suricata.sock");
    assert!(matches!(
        sur_act.dry_run_healthcheck(&intent).await,
        Err(CoreError::BackendUnavailable(_))
    ));

    let zeek_src = ZeekSource::new(ZeekConfig::default());
    assert_eq!(zeek_src.source_kind(), SourceKind::Zeek);

    let otlp_src = OtlpSource::new(OtlpConfig::default());
    assert_eq!(otlp_src.source_kind(), SourceKind::Otel);

    let decl_src =
        DeclarativeSource::new(ikshaka_ingest::declarative::DeclarativeCollectorConfig::default());
    assert_eq!(decl_src.source_kind(), SourceKind::Jsonl);
}
