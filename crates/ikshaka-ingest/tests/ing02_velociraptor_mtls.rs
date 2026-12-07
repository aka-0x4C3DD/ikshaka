#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use chrono::{TimeDelta, Utc};
use hmac::{Hmac, KeyInit, Mac};
use ikshaka_bus::{BusConfig, PriorityEventBus};
use ikshaka_core::{
    ActuatorKind, ApprovalGate, ApprovalRequest, ApprovalScope, ArtifactId, ArtifactManifest,
    ArtifactVault, BlastRadiusTier, BusPriority, ContainmentActuator, ContainmentIntent,
    ContainmentOutcome, CoreError, EntityKind, EventBus, KillSwitch, KillTriggerSource, MediaKind,
    QualityFlag, SecurityProfile, Severity, SourceKind, TelemetrySource,
};
use ikshaka_ingest::declarative::verify_hmac_sha256_signature;
use ikshaka_ingest::normalize::IngestDispatcher;
use ikshaka_ingest::rate_limit::{RateLimitConfig, SourceRateLimiter};
use ikshaka_ingest::tls::{
    LoopbackMtlsPki, build_mtls_server_config, build_tls_acceptor, tonic_client_mtls_config,
    tonic_server_mtls_config,
};
use ikshaka_ingest::velociraptor::{
    SignedWebhookConfig, SignedWebhookContainmentActuator, VelociraptorActuator,
    VelociraptorClientRole, VelociraptorConfig, VelociraptorContainmentActuator,
    VelociraptorSource, authorize_velociraptor_rpc, extract_hunt_id,
    extract_mtls_client_identities, proto,
};
use ikshaka_policy::{
    AtomicKillSwitch, ContainmentCoordinator, HybridEgressGate, PolicyApprovalGate, ProtectedAssets,
};
use ikshaka_storage::{CursorDedupStore, FsArtifactVault, VaultConfig};
use serde_json::Value;
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, oneshot};
use tokio_rustls::Accept;
use tonic::{Code, Request, Response, Status};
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

#[derive(Default)]
struct ServerState {
    hunts: HashMap<String, proto::HuntInfo>,
    vql_responses: Vec<proto::VqlResponse>,
    observed_cursors: Vec<String>,
    query_calls: usize,
    create_delay_ms: u64,
    next_hunt_seq: u64,
}

struct LoopbackVelociraptorService {
    state: Arc<Mutex<ServerState>>,
}

impl LoopbackVelociraptorService {
    fn new(state: Arc<Mutex<ServerState>>) -> Self {
        Self { state }
    }
}

#[tonic::async_trait]
impl proto::api_server::Api for LoopbackVelociraptorService {
    type QueryStream = tokio_stream::wrappers::ReceiverStream<Result<proto::VqlResponse, Status>>;

    async fn query(
        &self,
        request: Request<proto::VqlCollectorArgs>,
    ) -> Result<Response<Self::QueryStream>, Status> {
        authorize_velociraptor_rpc(&request, false, "ikshaka-ingest-ro", "ikshaka-ingest-rw")?;
        let args = request.into_inner();
        let responses = {
            let mut st = self.state.lock().await;
            st.query_calls += 1;
            for env in &args.env {
                if env.key == "IKSHAKA_CURSOR" {
                    st.observed_cursors.push(env.value.clone());
                }
            }
            let is_healthcheck = args
                .query
                .iter()
                .any(|q| q.vql.contains("info()") || q.name == "ikshaka_healthcheck");
            if is_healthcheck {
                vec![proto::VqlResponse {
                    response: r#"[{"Hostname":"velo-srv-01","Version":"0.77.4"}]"#.to_owned(),
                    columns: vec!["Hostname".to_owned(), "Version".to_owned()],
                    total_rows: 1,
                    part: 1,
                    query_id: "hc-1".to_owned(),
                    log: String::new(),
                    timestamp: 1_796_668_200,
                }]
            } else {
                st.vql_responses.clone()
            }
        };

        let (tx, rx) = tokio::sync::mpsc::channel(responses.len().max(1));
        tokio::spawn(async move {
            for resp in responses {
                if tx.send(Ok(resp)).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(tokio_stream::wrappers::ReceiverStream::new(
            rx,
        )))
    }

    async fn create_hunt(
        &self,
        request: Request<proto::CreateHuntRequest>,
    ) -> Result<Response<proto::CreateHuntResponse>, Status> {
        authorize_velociraptor_rpc(&request, true, "ikshaka-ingest-ro", "ikshaka-ingest-rw")?;
        let req = request.into_inner();
        let delay = {
            let st = self.state.lock().await;
            st.create_delay_ms
        };
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        let mut st = self.state.lock().await;
        st.next_hunt_seq += 1;
        let hunt_id = format!("H.{:016x}", st.next_hunt_seq);
        let info = proto::HuntInfo {
            hunt_id: hunt_id.clone(),
            description: req.description,
            state: "RUNNING".to_owned(),
            created_time: 1_796_668_200,
            expires: 1_796_668_200 + req.expires_secs,
            total_clients_scheduled: req.client_limit,
            total_clients_with_results: 0,
            total_clients_with_errors: 0,
            org_id: req.org_id,
        };
        st.hunts.insert(hunt_id.clone(), info.clone());
        Ok(Response::new(proto::CreateHuntResponse {
            hunt_id,
            hunt: Some(info),
        }))
    }

    async fn modify_hunt(
        &self,
        request: Request<proto::ModifyHuntRequest>,
    ) -> Result<Response<proto::ModifyHuntResponse>, Status> {
        authorize_velociraptor_rpc(&request, true, "ikshaka-ingest-ro", "ikshaka-ingest-rw")?;
        let req = request.into_inner();
        let mut st = self.state.lock().await;
        let hunt = st
            .hunts
            .get_mut(&req.hunt_id)
            .ok_or_else(|| Status::not_found(format!("hunt {} not found", req.hunt_id)))?;
        if !req.state.is_empty() {
            hunt.state = req.state;
        }
        if req.expires_secs > 0 {
            hunt.expires = hunt.created_time + req.expires_secs;
        }
        Ok(Response::new(proto::ModifyHuntResponse {
            hunt: Some(hunt.clone()),
        }))
    }

    async fn cancel_hunt(
        &self,
        request: Request<proto::CancelHuntRequest>,
    ) -> Result<Response<proto::CancelHuntResponse>, Status> {
        authorize_velociraptor_rpc(&request, true, "ikshaka-ingest-ro", "ikshaka-ingest-rw")?;
        let req = request.into_inner();
        let mut st = self.state.lock().await;
        let hunt = st
            .hunts
            .get_mut(&req.hunt_id)
            .ok_or_else(|| Status::not_found(format!("hunt {} not found", req.hunt_id)))?;
        hunt.state = "STOPPED".to_owned();
        Ok(Response::new(proto::CancelHuntResponse {
            hunt_id: req.hunt_id,
            state: "STOPPED".to_owned(),
        }))
    }

    async fn get_hunt(
        &self,
        request: Request<proto::GetHuntRequest>,
    ) -> Result<Response<proto::GetHuntResponse>, Status> {
        authorize_velociraptor_rpc(&request, false, "ikshaka-ingest-ro", "ikshaka-ingest-rw")?;
        let req = request.into_inner();
        let st = self.state.lock().await;
        let hunt = st
            .hunts
            .get(&req.hunt_id)
            .cloned()
            .ok_or_else(|| Status::not_found(format!("hunt {} not found", req.hunt_id)))?;
        Ok(Response::new(proto::GetHuntResponse { hunt: Some(hunt) }))
    }

    async fn list_clients(
        &self,
        request: Request<proto::ListClientsRequest>,
    ) -> Result<Response<proto::ListClientsResponse>, Status> {
        authorize_velociraptor_rpc(&request, false, "ikshaka-ingest-ro", "ikshaka-ingest-rw")?;
        Ok(Response::new(proto::ListClientsResponse {
            clients: vec![proto::ClientInfo {
                client_id: "C.1122334455667788".to_owned(),
                hostname: "win-ws-01.corp".to_owned(),
                os: "windows".to_owned(),
                architecture: "amd64".to_owned(),
                last_seen_at: 1_796_668_200,
                labels: vec!["edr".to_owned()],
            }],
        }))
    }
}

async fn spawn_velociraptor_server(
    pki: &LoopbackMtlsPki,
    state: Arc<Mutex<ServerState>>,
) -> (SocketAddr, oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let server_tls = tonic_server_mtls_config(
        pki.server_cert_pem.as_bytes(),
        pki.server_key_pem.as_bytes(),
        pki.ca_cert_pem.as_bytes(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let (tx, rx) = oneshot::channel();
    let handle = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .tls_config(server_tls)
            .expect("tls config")
            .add_service(proto::api_server::ApiServer::new(
                LoopbackVelociraptorService::new(state),
            ))
            .serve_with_incoming_shutdown(incoming, async {
                let _ = rx.await;
            })
            .await
            .expect("velociraptor server runs");
    });
    (addr, tx, handle)
}

fn base_config(pki: &LoopbackMtlsPki, addr: SocketAddr) -> VelociraptorConfig {
    VelociraptorConfig {
        endpoint: format!("https://127.0.0.1:{}", addr.port()),
        domain_name: "localhost".to_owned(),
        source_instance: "velo-prod-01".to_owned(),
        tenant_scope: "soc-prod".to_owned(),
        ca_pem: pki.ca_cert_pem.as_bytes().to_vec(),
        ro_cert_pem: pki.ro_client_cert_pem.as_bytes().to_vec(),
        ro_key_pem: pki.ro_client_key_pem.as_bytes().to_vec(),
        rw_cert_pem: Some(pki.rw_client_cert_pem.as_bytes().to_vec()),
        rw_key_pem: Some(pki.rw_client_key_pem.as_bytes().to_vec()),
        poll_vql: "SELECT * FROM watch_monitoring(artifact='Windows.Events.ProcessCreation')"
            .to_owned(),
        max_frame_bytes: 1024 * 1024,
    }
}

#[tokio::test]
async fn velociraptor_mtls_rejects_untrusted_and_enforces_ro_rw_rbac() {
    let pki = LoopbackMtlsPki::generate("ikshaka-ing02-rbac").expect("pki");
    let state = Arc::new(Mutex::new(ServerState::default()));
    let (addr, shutdown_tx, srv_handle) = spawn_velociraptor_server(&pki, state.clone()).await;
    let cfg = base_config(&pki, addr);

    // Check ASN.1 DER identity extraction helper directly
    let ro_der = ikshaka_ingest::tls::load_certs_from_pem(pki.ro_client_cert_pem.as_bytes())
        .expect("load ro der");
    let ro_ids = extract_mtls_client_identities(&ro_der);
    assert!(
        ro_ids.iter().any(|id| id == "ikshaka-ingest-ro"),
        "expected ikshaka-ingest-ro identity in {ro_ids:?}"
    );
    assert_eq!(
        ikshaka_ingest::velociraptor::classify_mtls_role(
            Some(&ro_der),
            "ikshaka-ingest-ro",
            "ikshaka-ingest-rw"
        ),
        VelociraptorClientRole::ReadOnly
    );

    // Untrusted certificate fails mTLS handshake or RPC
    let bad_tls = tonic_client_mtls_config(
        pki.untrusted_client_cert_pem.as_bytes(),
        pki.untrusted_client_key_pem.as_bytes(),
        pki.ca_cert_pem.as_bytes(),
        "localhost",
    );
    if let Ok(bad_ch) = tonic::transport::Endpoint::from_shared(cfg.endpoint.clone())
        .expect("uri")
        .tls_config(bad_tls)
        .expect("tls")
        .connect()
        .await
    {
        let mut bad_client = proto::api_client::ApiClient::new(bad_ch);
        assert!(
            bad_client
                .list_clients(proto::ListClientsRequest::default())
                .await
                .is_err(),
            "untrusted client certificate must be rejected"
        );
    }

    // RO client allowed on ListClients / Query / GetHunt, rejected PermissionDenied on write RPCs
    let ro_chan = cfg
        .ro_endpoint()
        .expect("ro endpoint")
        .connect()
        .await
        .expect("ro connect");
    let mut ro_client = proto::api_client::ApiClient::new(ro_chan);

    let clients = ro_client
        .list_clients(proto::ListClientsRequest::default())
        .await
        .expect("RO list_clients allowed")
        .into_inner();
    assert_eq!(clients.clients.len(), 1);

    let mut q_stream = ro_client
        .query(proto::VqlCollectorArgs {
            query: vec![proto::VqlRequest {
                name: "ikshaka_healthcheck".to_owned(),
                vql: "SELECT * FROM info()".to_owned(),
            }],
            ..Default::default()
        })
        .await
        .expect("RO query allowed")
        .into_inner();
    assert!(q_stream.message().await.expect("stream frame").is_some());

    let ro_create_err = ro_client
        .create_hunt(proto::CreateHuntRequest {
            description: "unauthorized".to_owned(),
            ..Default::default()
        })
        .await
        .expect_err("RO CreateHunt must fail with PermissionDenied");
    assert_eq!(ro_create_err.code(), Code::PermissionDenied);

    let ro_mod_err = ro_client
        .modify_hunt(proto::ModifyHuntRequest {
            hunt_id: "H.1".to_owned(),
            state: "STOPPED".to_owned(),
            ..Default::default()
        })
        .await
        .expect_err("RO ModifyHunt must fail with PermissionDenied");
    assert_eq!(ro_mod_err.code(), Code::PermissionDenied);

    let ro_cancel_err = ro_client
        .cancel_hunt(proto::CancelHuntRequest {
            hunt_id: "H.1".to_owned(),
            reason: "test".to_owned(),
            ..Default::default()
        })
        .await
        .expect_err("RO CancelHunt must fail with PermissionDenied");
    assert_eq!(ro_cancel_err.code(), Code::PermissionDenied);

    // RW client allowed on CreateHunt, ModifyHunt, CancelHunt, and GetHunt
    let rw_chan = cfg
        .rw_endpoint()
        .expect("rw endpoint")
        .connect()
        .await
        .expect("rw connect");
    let mut rw_client = proto::api_client::ApiClient::new(rw_chan);
    let created = rw_client
        .create_hunt(proto::CreateHuntRequest {
            description: "contain-c2".to_owned(),
            artifacts: vec!["Windows.Remediation.Quarantine".to_owned()],
            expires_secs: 600,
            client_limit: 1,
            ops_per_second: 5,
            org_id: "soc-prod".to_owned(),
            ..Default::default()
        })
        .await
        .expect("RW CreateHunt succeeds")
        .into_inner();
    assert!(!created.hunt_id.is_empty());

    // RO client can GetHunt for the created hunt
    let got = ro_client
        .get_hunt(proto::GetHuntRequest {
            hunt_id: created.hunt_id.clone(),
            org_id: "soc-prod".to_owned(),
        })
        .await
        .expect("RO GetHunt allowed")
        .into_inner();
    assert_eq!(got.hunt.expect("hunt info").state, "RUNNING");

    rw_client
        .modify_hunt(proto::ModifyHuntRequest {
            hunt_id: created.hunt_id.clone(),
            state: "PAUSED".to_owned(),
            expires_secs: 900,
            org_id: "soc-prod".to_owned(),
        })
        .await
        .expect("RW ModifyHunt allowed");

    let cancelled = rw_client
        .cancel_hunt(proto::CancelHuntRequest {
            hunt_id: created.hunt_id,
            reason: "rollback".to_owned(),
            org_id: "soc-prod".to_owned(),
        })
        .await
        .expect("RW CancelHunt allowed")
        .into_inner();
    assert_eq!(cancelled.state, "STOPPED");

    let _ = shutdown_tx.send(());
    srv_handle.await.expect("server shutdown");
}

#[tokio::test]
async fn velociraptor_source_polls_vql_normalizes_persists_cursor_and_enforces_limits() {
    let dir = TempDirGuard::new("ikshaka-ing02-src");
    let pki = LoopbackMtlsPki::generate("ikshaka-ing02-src").expect("pki");

    let now = Utc::now();
    let skewed_ts = (now - TimeDelta::seconds(18)).to_rfc3339();
    let fresh_ts = now.to_rfc3339();

    let rows = serde_json::json!([
        {
            "Timestamp": fresh_ts,
            "ClientId": "C.9988776655443322",
            "Hostname": "workstation-19",
            "Severity": "high",
            "Confidence": 0.96,
            "Pid": 4204,
            "Ppid": 812,
            "Exe": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "CommandLine": "powershell.exe -enc SQBFAFgA",
            "Username": "DOMAIN\\jdoe",
            "Sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "SrcIp": "10.42.1.19",
            "SrcPort": 51120,
            "DstIp": "203.0.113.88",
            "DstPort": 443,
            "Proto": "tcp",
            "Domain": "c2.evil-example.invalid",
            "Artifact": "Windows.Detection.PowerShell",
            "Mitre": ["TA0002", "T1059.001"],
            "Cursor": 101
        },
        {
            "Timestamp": skewed_ts,
            "ClientId": "C.1122334455667788",
            "Hostname": "srv-edge-02",
            "Severity": "info",
            "Confidence": 0.60,
            "Artifact": "Linux.Sys.Heartbeat",
            "Cursor": 102
        }
    ]);

    let state = Arc::new(Mutex::new(ServerState {
        vql_responses: vec![proto::VqlResponse {
            response: rows.to_string(),
            columns: vec!["Timestamp".to_owned(), "Hostname".to_owned()],
            total_rows: 2,
            part: 1,
            query_id: "q-poll-1".to_owned(),
            log: String::new(),
            timestamp: 1_796_668_200,
        }],
        ..Default::default()
    }));
    let (addr, shutdown_tx, srv_handle) = spawn_velociraptor_server(&pki, state.clone()).await;

    let bus = Arc::new(
        PriorityEventBus::open(BusConfig::default(), dir.path().join("bus.redb")).expect("bus"),
    );
    let vault = Arc::new(
        FsArtifactVault::open(VaultConfig::new(dir.path().join("vault"), 4 * 1024 * 1024))
            .expect("vault"),
    );
    let dispatcher = Arc::new(IngestDispatcher::from_priority_bus(
        bus.clone(),
        Some(vault.clone()),
    ));
    let cursor_store =
        Arc::new(CursorDedupStore::open(dir.path().join("cursors.redb"), 1024).expect("cursor"));
    let limiter = Arc::new(
        SourceRateLimiter::new(RateLimitConfig {
            capacity: 2,
            refill_per_sec: 0.001,
            max_frame_bytes: 1024 * 1024,
            max_line_bytes: 64 * 1024,
            max_tracked_sources: 32,
        })
        .expect("limiter"),
    );

    let cfg = base_config(&pki, addr);
    let src = VelociraptorSource::new(cfg.clone())
        .with_cursor_store(cursor_store.clone())
        .with_dispatcher(dispatcher)
        .with_rate_limiter(limiter.clone());

    src.connect().await.expect("RO connect succeeds");
    assert!(src.health_status().await.expect("healthy"));

    let batch = src.poll_batch(16).await.expect("poll batch");
    assert_eq!(batch.len(), 2);

    let high_ev = &batch[0];
    assert_eq!(high_ev.source_kind, SourceKind::Velociraptor);
    assert_eq!(high_ev.severity, Severity::High);
    assert_eq!(high_ev.host_id.as_deref(), Some("workstation-19"));
    assert_eq!(
        high_ev.mitre_tactics,
        vec!["execution".to_owned(), "T1059.001".to_owned()]
    );
    assert!(high_ev.process_ctx.is_some());
    assert!(high_ev.network_tuple.is_some());
    assert!(
        high_ev
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Domain && e.id == "c2.evil-example.invalid")
    );
    let raw_ref = high_ev.raw_ref.clone().expect("raw vaulted");
    assert!(!vault.load(&raw_ref).await.expect("load raw").is_empty());
    high_ev.verify_integrity().expect("integrity ok");

    let skewed_ev = &batch[1];
    assert_eq!(skewed_ev.quality_flags, vec![QualityFlag::ClockSkewWarn]);
    skewed_ev.verify_integrity().expect("skewed integrity ok");

    // Verify both events arrived on PriorityEventBus
    let m1 = bus.recv().await.expect("bus recv 1").expect("msg 1");
    let m2 = bus.recv().await.expect("bus recv 2").expect("msg 2");
    assert_eq!(m1.priority, BusPriority::P0);
    assert_eq!(m2.priority, BusPriority::P2);

    // Cursor persisted at 102; re-polling same rows deduplicates to 0 new events AND sends IKSHAKA_CURSOR=102
    assert_eq!(
        cursor_store
            .get_cursor("velociraptor:velo-prod-01")
            .expect("get cursor"),
        Some(102)
    );
    let dup_batch = src.poll_once().await.expect("re-poll dedup");
    assert!(dup_batch.is_empty(), "duplicate rows must be deduplicated");
    {
        let st = state.lock().await;
        assert!(
            st.observed_cursors.iter().any(|c| c == "102"),
            "cursor 102 should be sent on subsequent poll: {:?}",
            st.observed_cursors
        );
    }

    // Frame limit check rejects oversized VqlResponse
    // First test SourceRateLimiter: bucket is now empty -> new P2 row throttled while P0 bypasses
    {
        let burst_rows = serde_json::json!([
            {
                "Timestamp": fresh_ts,
                "ClientId": "C.burst1",
                "Hostname": "burst-host",
                "Severity": "info",
                "Artifact": "Linux.Sys.Noise",
                "Cursor": 103
            },
            {
                "Timestamp": fresh_ts,
                "ClientId": "C.burst2",
                "Hostname": "burst-host",
                "Severity": "critical",
                "Artifact": "Linux.Detection.Rootkit",
                "Cursor": 104
            }
        ]);
        let mut st = state.lock().await;
        st.vql_responses = vec![proto::VqlResponse {
            response: burst_rows.to_string(),
            columns: vec!["Timestamp".to_owned()],
            total_rows: 2,
            part: 2,
            query_id: "q-poll-2".to_owned(),
            log: String::new(),
            timestamp: 1_796_668_210,
        }];
    }
    let burst_batch = src.poll_once().await.expect("burst poll");
    assert_eq!(burst_batch.len(), 1, "P2 throttled while P0 bypasses");
    assert_eq!(burst_batch[0].severity, Severity::Critical);
    assert_eq!(limiter.total_shed(), 1);

    // Frame limit check rejects oversized gRPC payloads on both connect and VqlResponse poll
    let mut tiny_cfg = cfg.clone();
    tiny_cfg.max_frame_bytes = 32;
    let tiny_src = VelociraptorSource::new(tiny_cfg);
    assert!(tiny_src.connect().await.is_err());

    let mut small_cfg = cfg.clone();
    small_cfg.max_frame_bytes = 128;
    let small_src = VelociraptorSource::new(small_cfg);
    small_src.connect().await.expect("connect small cap");
    assert!(small_src.poll_once().await.is_err());

    let _ = shutdown_tx.send(());
    srv_handle.await.expect("server stopped");
}

#[tokio::test]
async fn velociraptor_actuator_policy_gate_kill_switch_apply_and_rollback() {
    let pki = LoopbackMtlsPki::generate("ikshaka-ing02-act").expect("pki");
    let state = Arc::new(Mutex::new(ServerState::default()));
    let (addr, shutdown_tx, srv_handle) = spawn_velociraptor_server(&pki, state.clone()).await;

    let kill_switch = Arc::new(AtomicKillSwitch::new());
    let mut protected = ProtectedAssets::default();
    protected.add_exact("C.dc01-protected");
    protected.add_cidr("10.10.0.0/16").expect("cidr");
    let gate = Arc::new(PolicyApprovalGate::new(
        SecurityProfile::Balanced,
        protected.clone(),
        kill_switch.clone(),
    ));
    let coord = ContainmentCoordinator::new(gate.clone(), kill_switch.clone());

    let cfg = base_config(&pki, addr);
    let act = VelociraptorContainmentActuator::new(cfg)
        .with_kill_switch(kill_switch.clone())
        .with_approval_gate(gate.clone())
        .with_protected_assets(protected);
    let _alias_check: &VelociraptorActuator = &act;
    act.connect().await.expect("connect actuator");

    let now = Utc::now();
    let params = BTreeMap::from([
        (
            "artifact".to_owned(),
            "Windows.Remediation.Quarantine".to_owned(),
        ),
        ("action".to_owned(), "isolate".to_owned()),
    ]);
    let intent = ContainmentIntent {
        intent_id: Uuid::now_v7(),
        actuator_kind: ActuatorKind::VelociraptorHunt,
        operation_kind: "velociraptor.create_hunt".to_owned(),
        target: "C.9988776655443322".to_owned(),
        ttl_secs: Some(300),
        rollback_token: "rb-velo-01".to_owned(),
        parameters: params.clone(),
        ticket_id: None,
    };

    // 1. RO dry_run_healthcheck passes via real RO gRPC
    let dry_run = act
        .dry_run_healthcheck(&intent)
        .await
        .expect("dry_run_healthcheck");
    assert_eq!(dry_run.outcome, ContainmentOutcome::DryRunPassed);

    // 2. Protected asset rejected fail-closed
    let protected_intent = ContainmentIntent {
        target: "C.dc01-protected".to_owned(),
        ..intent.clone()
    };
    assert!(matches!(
        act.dry_run_healthcheck(&protected_intent).await,
        Err(CoreError::PolicyViolation { .. })
    ));

    // 3. Missing ticket rejected fail-closed
    assert!(matches!(
        act.apply(&intent, None).await,
        Err(CoreError::ApprovalDenied { .. })
    ));

    // 4. Issue exact-bound ticket and test parameter drift rejection
    let req = ApprovalRequest::new(
        "velociraptor.create_hunt",
        VelociraptorContainmentActuator::canonical_arguments_for_intent(&intent),
        &intent.target,
        "sess-velo-1",
        BlastRadiusTier::HighImpact,
        "CancelHunt",
        SecurityProfile::Balanced,
        now,
        now + TimeDelta::minutes(10),
    )
    .expect("approval request");
    let ticket = gate
        .issue_human_ticket(
            &req,
            ApprovalScope::AllowOnce,
            now + TimeDelta::minutes(10),
            "operator-alice",
        )
        .expect("issue ticket");

    let drifted_intent = ContainmentIntent {
        parameters: BTreeMap::from([
            (
                "artifact".to_owned(),
                "Windows.Remediation.WipeHost".to_owned(),
            ),
            ("action".to_owned(), "isolate".to_owned()),
        ]),
        ticket_id: Some(ticket.ticket_id),
        ..intent.clone()
    };
    assert!(matches!(
        act.apply(&drifted_intent, Some(&ticket)).await,
        Err(CoreError::TicketMismatch { .. })
    ));

    let wrong_target = ContainmentIntent {
        target: "C.other-host".to_owned(),
        ticket_id: Some(ticket.ticket_id),
        ..intent.clone()
    };
    assert!(matches!(
        act.apply(&wrong_target, Some(&ticket)).await,
        Err(CoreError::TicketMismatch { .. })
    ));

    // 5. Revoked ticket fails closed
    let rev_req = ApprovalRequest::new(
        "velociraptor.create_hunt",
        VelociraptorContainmentActuator::canonical_arguments_for_intent(&intent),
        &intent.target,
        "sess-velo-rev",
        BlastRadiusTier::HighImpact,
        "CancelHunt",
        SecurityProfile::Balanced,
        now,
        now + TimeDelta::minutes(10),
    )
    .expect("rev req");
    let revoked_ticket = gate
        .issue_human_ticket(
            &rev_req,
            ApprovalScope::AllowOnce,
            now + TimeDelta::minutes(10),
            "operator-alice",
        )
        .expect("issue rev ticket");
    gate.revoke_ticket(revoked_ticket.ticket_id)
        .await
        .expect("revoke");
    let rev_intent = ContainmentIntent {
        ticket_id: Some(revoked_ticket.ticket_id),
        ..intent.clone()
    };
    assert!(matches!(
        act.apply(&rev_intent, Some(&revoked_ticket)).await,
        Err(CoreError::ApprovalDenied { .. })
    ));

    // 6. KillSwitch blocks apply when tripped
    kill_switch.trigger(
        KillTriggerSource::HotkeyCtrlShiftK,
        Some("operator-alice".to_owned()),
        "halt test".to_owned(),
    );
    let bound_intent = ContainmentIntent {
        ticket_id: Some(ticket.ticket_id),
        ..intent.clone()
    };
    assert!(matches!(
        act.apply(&bound_intent, Some(&ticket)).await,
        Err(CoreError::KillSwitchActive)
    ));
    kill_switch.reset("operator-alice").expect("reset ks");

    // Note: tickets issued prior to a KillSwitch assertion are permanently invalidated by PolicyApprovalGate.
    let fresh_req = ApprovalRequest::new(
        "velociraptor.create_hunt",
        VelociraptorContainmentActuator::canonical_arguments_for_intent(&bound_intent),
        &bound_intent.target,
        "sess-velo-live",
        BlastRadiusTier::HighImpact,
        "CancelHunt",
        SecurityProfile::Balanced,
        now,
        now + TimeDelta::minutes(10),
    )
    .expect("fresh req");
    let fresh_ticket = gate
        .issue_human_ticket(
            &fresh_req,
            ApprovalScope::AllowOnce,
            now + TimeDelta::minutes(10),
            "operator-alice",
        )
        .expect("issue fresh ticket");
    let live_intent = ContainmentIntent {
        ticket_id: Some(fresh_ticket.ticket_id),
        ..bound_intent.clone()
    };

    // 7. Execute via ContainmentCoordinator -> issues RW CreateHunt and returns receipt with hunt_id
    let applied = coord
        .execute_containment(&act, &live_intent, &fresh_req, Some(&fresh_ticket))
        .await
        .expect("coord execute_containment");
    assert_eq!(applied.outcome, ContainmentOutcome::Applied);
    let hunt_id = extract_hunt_id(&applied)
        .expect("receipt carries hunt_id")
        .to_owned();
    {
        let st = state.lock().await;
        let hunt = st.hunts.get(&hunt_id).expect("hunt exists on server");
        assert_eq!(hunt.state, "RUNNING");
    }

    // Replaying consumed AllowOnce ticket directly to actuator fails closed
    assert!(matches!(
        act.apply(&live_intent, Some(&fresh_ticket)).await,
        Err(CoreError::ApprovalDenied { .. })
    ));

    // 8. Undo / rollback_or_compensate issues RW CancelHunt -> STOPPED
    let rolled_back = coord
        .undo(&act, &applied)
        .await
        .expect("rollback_or_compensate");
    assert_eq!(rolled_back.outcome, ContainmentOutcome::RolledBack);
    {
        let st = state.lock().await;
        let hunt = st.hunts.get(&hunt_id).expect("hunt exists");
        assert_eq!(hunt.state, "STOPPED");
    }

    // 9. Mid-flight KillSwitch abort compensates cleanly
    {
        let mut st = state.lock().await;
        st.create_delay_ms = 250;
    }
    let mid_intent = ContainmentIntent {
        intent_id: Uuid::now_v7(),
        rollback_token: "rb-velo-midflight".to_owned(),
        ticket_id: None,
        ..live_intent.clone()
    };
    let mid_req = ApprovalRequest::new(
        "velociraptor.create_hunt",
        VelociraptorContainmentActuator::canonical_arguments_for_intent(&mid_intent),
        &mid_intent.target,
        "sess-velo-mid",
        BlastRadiusTier::HighImpact,
        "CancelHunt",
        SecurityProfile::Balanced,
        now,
        now + TimeDelta::minutes(10),
    )
    .expect("mid req");
    let mid_ticket = gate
        .issue_human_ticket(
            &mid_req,
            ApprovalScope::AllowOnce,
            now + TimeDelta::minutes(10),
            "operator-alice",
        )
        .expect("mid ticket");
    let mid_intent = ContainmentIntent {
        ticket_id: Some(mid_ticket.ticket_id),
        ..mid_intent
    };

    let ks_clone = kill_switch.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        ks_clone.trigger(
            KillTriggerSource::HotkeyF12,
            Some("operator-alice".to_owned()),
            "midflight halt".to_owned(),
        );
    });
    let mid_res = coord
        .execute_containment(&act, &mid_intent, &mid_req, Some(&mid_ticket))
        .await
        .expect("midflight execute returns AbortedByKillSwitch receipt");
    assert_eq!(mid_res.outcome, ContainmentOutcome::AbortedByKillSwitch);

    let _ = shutdown_tx.send(());
    srv_handle.await.expect("server shutdown");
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
}

impl AsyncRead for LazyHandshakeStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        loop {
            match &mut self.state {
                LazyStreamState::Handshaking(accept) => match std::pin::Pin::new(accept).poll(cx) {
                    std::task::Poll::Pending => return std::task::Poll::Pending,
                    std::task::Poll::Ready(Ok(tls)) => {
                        self.state = LazyStreamState::Streaming(tls);
                    }
                    std::task::Poll::Ready(Err(e)) => {
                        self.state = LazyStreamState::Broken;
                        return std::task::Poll::Ready(Err(e));
                    }
                },
                LazyStreamState::Streaming(tls) => {
                    return std::pin::Pin::new(tls).poll_read(cx, buf);
                }
                LazyStreamState::Broken => {
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "TLS handshake failed",
                    )));
                }
            }
        }
    }
}

impl AsyncWrite for LazyHandshakeStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        loop {
            match &mut self.state {
                LazyStreamState::Handshaking(accept) => match std::pin::Pin::new(accept).poll(cx) {
                    std::task::Poll::Pending => return std::task::Poll::Pending,
                    std::task::Poll::Ready(Ok(tls)) => {
                        self.state = LazyStreamState::Streaming(tls);
                    }
                    std::task::Poll::Ready(Err(e)) => {
                        self.state = LazyStreamState::Broken;
                        return std::task::Poll::Ready(Err(e));
                    }
                },
                LazyStreamState::Streaming(tls) => {
                    return std::pin::Pin::new(tls).poll_write(cx, buf);
                }
                LazyStreamState::Broken => {
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "TLS handshake failed",
                    )));
                }
            }
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut self.state {
            LazyStreamState::Handshaking(_) => std::task::Poll::Ready(Ok(())),
            LazyStreamState::Streaming(tls) => std::pin::Pin::new(tls).poll_flush(cx),
            LazyStreamState::Broken => std::task::Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut self.state {
            LazyStreamState::Handshaking(_) | LazyStreamState::Broken => {
                std::task::Poll::Ready(Ok(()))
            }
            LazyStreamState::Streaming(tls) => std::pin::Pin::new(tls).poll_shutdown(cx),
        }
    }
}

struct MtlsTcpListener {
    tcp: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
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

#[derive(Clone)]
struct WebhookServerState {
    hmac_secret: Vec<u8>,
    healthchecks: Arc<AtomicUsize>,
    applies: Arc<AtomicUsize>,
    rollbacks: Arc<AtomicUsize>,
    active_blocks: Arc<Mutex<Vec<String>>>,
}

async fn webhook_handler(
    State(st): State<WebhookServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    let Some(sig) = headers
        .get("x-ikshaka-signature")
        .and_then(|v| v.to_str().ok())
    else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "missing signature"})),
        );
    };
    if verify_hmac_sha256_signature(&st.hmac_secret, &body, sig).is_err() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "invalid hmac signature"})),
        );
    }
    let payload: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let action = payload["action"].as_str().unwrap_or("");
    let target = payload["target"].as_str().unwrap_or("").to_owned();

    match action {
        "dry_run_healthcheck" => {
            st.healthchecks.fetch_add(1, Ordering::SeqCst);
            (
                StatusCode::OK,
                Json(serde_json::json!({"status": "ready", "target": target})),
            )
        }
        "apply" => {
            st.applies.fetch_add(1, Ordering::SeqCst);
            st.active_blocks.lock().await.push(target.clone());
            (
                StatusCode::OK,
                Json(serde_json::json!({"status": "applied", "target": target})),
            )
        }
        "rollback" => {
            st.rollbacks.fetch_add(1, Ordering::SeqCst);
            st.active_blocks.lock().await.retain(|t| t != &target);
            (
                StatusCode::OK,
                Json(serde_json::json!({"status": "rolled_back", "target": target})),
            )
        }
        _ => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "unknown action"})),
        ),
    }
}

#[tokio::test]
async fn signed_webhook_actuator_enforces_mtls_hmac_policy_and_rollback() {
    let pki = LoopbackMtlsPki::generate("ikshaka-ing02-webhook").expect("pki");
    let secret = b"ikshaka-webhook-hmac-key-2026".to_vec();

    // Verify HMAC vector sanity
    let mut mac = Hmac::<Sha256>::new_from_slice(&secret).expect("hmac");
    mac.update(b"probe");
    assert_eq!(mac.finalize().into_bytes().len(), 32);

    let server_tls = build_mtls_server_config(
        pki.server_cert_pem.as_bytes(),
        pki.server_key_pem.as_bytes(),
        pki.ca_cert_pem.as_bytes(),
    )
    .expect("mtls server cfg");
    let acceptor = build_tls_acceptor(server_tls);
    let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = tcp.local_addr().expect("addr");

    let wh_state = WebhookServerState {
        hmac_secret: secret.clone(),
        healthchecks: Arc::new(AtomicUsize::new(0)),
        applies: Arc::new(AtomicUsize::new(0)),
        rollbacks: Arc::new(AtomicUsize::new(0)),
        active_blocks: Arc::new(Mutex::new(Vec::new())),
    };
    let router = Router::new()
        .route("/v1/containment/healthcheck", post(webhook_handler))
        .route("/v1/containment/apply", post(webhook_handler))
        .route("/v1/containment/rollback", post(webhook_handler))
        .with_state(wh_state.clone());

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        axum::serve(MtlsTcpListener { tcp, acceptor }, router)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await
            .expect("webhook server runs");
    });

    let kill_switch = Arc::new(AtomicKillSwitch::new());
    let mut protected = ProtectedAssets::default();
    protected.add_exact("bastion-01.internal");
    let gate = Arc::new(PolicyApprovalGate::new(
        SecurityProfile::Balanced,
        protected.clone(),
        kill_switch.clone(),
    ));
    let coord = ContainmentCoordinator::new(gate.clone(), kill_switch.clone());

    let wh_cfg = SignedWebhookConfig {
        endpoint: format!("https://127.0.0.1:{}", addr.port()),
        domain_name: "localhost".to_owned(),
        healthcheck_path: "/v1/containment/healthcheck".to_owned(),
        apply_path: "/v1/containment/apply".to_owned(),
        rollback_path: "/v1/containment/rollback".to_owned(),
        ca_pem: pki.ca_cert_pem.as_bytes().to_vec(),
        client_cert_pem: pki.rw_client_cert_pem.as_bytes().to_vec(),
        client_key_pem: pki.rw_client_key_pem.as_bytes().to_vec(),
        hmac_secret: zeroize::Zeroizing::new(secret.clone()),
        timeout: Duration::from_secs(5),
    };
    let actuator = SignedWebhookContainmentActuator::new(wh_cfg.clone())
        .expect("build webhook actuator")
        .with_kill_switch(kill_switch.clone())
        .with_approval_gate(gate.clone())
        .with_protected_assets(protected.clone());
    assert_eq!(actuator.actuator_kind(), ActuatorKind::ExternalWebhook);

    // Untrusted client cert fails mTLS handshake
    let untrusted_cfg = SignedWebhookConfig {
        client_cert_pem: pki.untrusted_client_cert_pem.as_bytes().to_vec(),
        client_key_pem: pki.untrusted_client_key_pem.as_bytes().to_vec(),
        ..wh_cfg.clone()
    };
    let untrusted_act =
        SignedWebhookContainmentActuator::new(untrusted_cfg).expect("untrusted act");
    let now = Utc::now();
    let intent = ContainmentIntent {
        intent_id: Uuid::now_v7(),
        actuator_kind: ActuatorKind::ExternalWebhook,
        operation_kind: "webhook.block_ip".to_owned(),
        target: "203.0.113.99".to_owned(),
        ttl_secs: Some(300),
        rollback_token: "rb-wh-01".to_owned(),
        parameters: BTreeMap::from([("action".to_owned(), "drop".to_owned())]),
        ticket_id: None,
    };
    assert!(untrusted_act.dry_run_healthcheck(&intent).await.is_err());

    // Wrong HMAC fails 401 -> DryRunFailed / Error
    let bad_hmac_cfg = SignedWebhookConfig {
        hmac_secret: zeroize::Zeroizing::new(b"wrong-hmac-secret".to_vec()),
        ..wh_cfg
    };
    let bad_hmac_act = SignedWebhookContainmentActuator::new(bad_hmac_cfg).expect("bad hmac act");
    let bad_hc = bad_hmac_act
        .dry_run_healthcheck(&intent)
        .await
        .expect("401 produces DryRunFailed");
    assert_eq!(bad_hc.outcome, ContainmentOutcome::DryRunFailed);

    // Missing ticket or tripped KillSwitch fails closed on SignedWebhookContainmentActuator
    assert!(matches!(
        actuator.apply(&intent, None).await,
        Err(CoreError::ApprovalDenied { .. })
    ));
    kill_switch.trigger(
        KillTriggerSource::CliCommand,
        Some("operator-bob".to_owned()),
        "webhook halt".to_owned(),
    );
    assert!(matches!(
        actuator.dry_run_healthcheck(&intent).await,
        Err(CoreError::KillSwitchActive)
    ));
    kill_switch.reset("operator-bob").expect("reset ks");

    // Valid ticket + mTLS + HMAC via ContainmentCoordinator -> Applied -> Undo -> RolledBack
    let req = ApprovalRequest::new(
        "webhook.block_ip",
        VelociraptorContainmentActuator::canonical_arguments_for_intent(&intent),
        &intent.target,
        "sess-wh-1",
        BlastRadiusTier::HighImpact,
        "DELETE firewall rule",
        SecurityProfile::Balanced,
        now,
        now + TimeDelta::minutes(5),
    )
    .expect("req");
    let ticket = gate
        .issue_human_ticket(
            &req,
            ApprovalScope::AllowOnce,
            now + TimeDelta::minutes(5),
            "operator-bob",
        )
        .expect("ticket");
    let bound_intent = ContainmentIntent {
        ticket_id: Some(ticket.ticket_id),
        ..intent.clone()
    };

    let applied = coord
        .execute_containment(&actuator, &bound_intent, &req, Some(&ticket))
        .await
        .expect("webhook containment applied");
    assert_eq!(applied.outcome, ContainmentOutcome::Applied);
    assert_eq!(wh_state.healthchecks.load(Ordering::SeqCst), 1);
    assert_eq!(wh_state.applies.load(Ordering::SeqCst), 1);
    assert_eq!(
        wh_state.active_blocks.lock().await.as_slice(),
        ["203.0.113.99"]
    );

    let rolled_back = coord.undo(&actuator, &applied).await.expect("webhook undo");
    assert_eq!(rolled_back.outcome, ContainmentOutcome::RolledBack);
    assert_eq!(wh_state.rollbacks.load(Ordering::SeqCst), 1);
    assert!(wh_state.active_blocks.lock().await.is_empty());

    let _ = shutdown_tx.send(());
    srv.await.expect("webhook srv stopped");
}

#[cfg(unix)]
struct ShortUdsDirGuard {
    path: PathBuf,
}

#[cfg(unix)]
impl ShortUdsDirGuard {
    fn new() -> Self {
        let short = format!("ikv-{}", &Uuid::now_v7().simple().to_string()[..8]);
        let candidate = PathBuf::from("/tmp").join(&short);
        let path = if std::fs::create_dir_all(&candidate).is_ok() {
            candidate
        } else {
            let fb = std::env::temp_dir().join(&short);
            std::fs::create_dir_all(&fb).expect("create fallback UDS temp dir");
            fb
        };
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(unix)]
impl Drop for ShortUdsDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
async fn spawn_loopback_suricata_sc(
    sock_path: PathBuf,
) -> (oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    let listener = UnixListener::bind(&sock_path).expect("bind suricatasc socket");
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    tokio::spawn(async move {
                        let (rd, mut wr) = stream.into_split();
                        let mut reader = BufReader::new(rd);
                        let mut line = String::new();
                        while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                            let resp = serde_json::json!({"return": "OK", "message": "ok"});
                            let mut out = serde_json::to_vec(&resp).unwrap();
                            out.push(b'\n');
                            let _ = wr.write_all(&out).await;
                            let _ = wr.flush().await;
                            line.clear();
                        }
                    });
                }
            }
        }
    });
    (stop_tx, handle)
}

#[tokio::test]
async fn cross_actuator_hybrid_and_coordinator_allow_once_replay_blocked() {
    let pki = LoopbackMtlsPki::generate("ikshaka-ing02-replay").expect("pki");
    let state = Arc::new(Mutex::new(ServerState::default()));
    let (velo_addr, velo_shutdown, velo_srv) = spawn_velociraptor_server(&pki, state.clone()).await;

    let secret = b"ikshaka-replay-hmac-secret-2026".to_vec();
    let server_tls = build_mtls_server_config(
        pki.server_cert_pem.as_bytes(),
        pki.server_key_pem.as_bytes(),
        pki.ca_cert_pem.as_bytes(),
    )
    .expect("mtls server cfg");
    let acceptor = build_tls_acceptor(server_tls);
    let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind wh");
    let wh_addr = tcp.local_addr().expect("wh addr");
    let wh_state = WebhookServerState {
        hmac_secret: secret.clone(),
        healthchecks: Arc::new(AtomicUsize::new(0)),
        applies: Arc::new(AtomicUsize::new(0)),
        rollbacks: Arc::new(AtomicUsize::new(0)),
        active_blocks: Arc::new(Mutex::new(Vec::new())),
    };
    let router = Router::new()
        .route("/v1/containment/healthcheck", post(webhook_handler))
        .route("/v1/containment/apply", post(webhook_handler))
        .route("/v1/containment/rollback", post(webhook_handler))
        .with_state(wh_state.clone());
    let (wh_shutdown, wh_rx) = oneshot::channel::<()>();
    let wh_srv = tokio::spawn(async move {
        axum::serve(MtlsTcpListener { tcp, acceptor }, router)
            .with_graceful_shutdown(async {
                let _ = wh_rx.await;
            })
            .await
            .expect("webhook srv");
    });

    #[cfg(unix)]
    let uds_guard = ShortUdsDirGuard::new();
    #[cfg(unix)]
    let sur_sock = uds_guard.path().join("sc.sock");
    #[cfg(unix)]
    let (sur_shutdown, sur_srv) = spawn_loopback_suricata_sc(sur_sock.clone()).await;

    let kill_switch = Arc::new(AtomicKillSwitch::new());
    let gate = Arc::new(PolicyApprovalGate::new(
        SecurityProfile::Balanced,
        ProtectedAssets::default(),
        kill_switch.clone(),
    ));
    let coord = ContainmentCoordinator::new(gate.clone(), kill_switch.clone());

    let velo_cfg = base_config(&pki, velo_addr);
    let velo_a = VelociraptorContainmentActuator::new(velo_cfg.clone())
        .with_kill_switch(kill_switch.clone())
        .with_approval_gate(gate.clone());
    let velo_b = VelociraptorContainmentActuator::new(velo_cfg.clone())
        .with_kill_switch(kill_switch.clone())
        .with_approval_gate(gate.clone());
    velo_a.connect().await.expect("connect velo_a");
    velo_b.connect().await.expect("connect velo_b");

    let wh_cfg = SignedWebhookConfig {
        endpoint: format!("https://127.0.0.1:{}", wh_addr.port()),
        domain_name: "localhost".to_owned(),
        healthcheck_path: "/v1/containment/healthcheck".to_owned(),
        apply_path: "/v1/containment/apply".to_owned(),
        rollback_path: "/v1/containment/rollback".to_owned(),
        ca_pem: pki.ca_cert_pem.as_bytes().to_vec(),
        client_cert_pem: pki.rw_client_cert_pem.as_bytes().to_vec(),
        client_key_pem: pki.rw_client_key_pem.as_bytes().to_vec(),
        hmac_secret: zeroize::Zeroizing::new(secret),
        timeout: Duration::from_secs(5),
    };
    let wh_a = SignedWebhookContainmentActuator::new(wh_cfg.clone())
        .expect("wh_a")
        .with_kill_switch(kill_switch.clone())
        .with_approval_gate(gate.clone());
    let wh_b = SignedWebhookContainmentActuator::new(wh_cfg.clone())
        .expect("wh_b")
        .with_kill_switch(kill_switch.clone())
        .with_approval_gate(gate.clone());

    let now = Utc::now();

    // 1. Direct apply across Velociraptor actuators + simulated restart fails closed on second use
    let v_intent = ContainmentIntent {
        intent_id: Uuid::now_v7(),
        actuator_kind: ActuatorKind::VelociraptorHunt,
        operation_kind: "velociraptor.create_hunt".to_owned(),
        target: "C.cross-velo".to_owned(),
        ttl_secs: Some(300),
        rollback_token: "rb-cross-v".to_owned(),
        parameters: BTreeMap::from([("artifact".to_owned(), "Linux.Sys.Ps".to_owned())]),
        ticket_id: None,
    };
    let v_req = ApprovalRequest::new(
        "velociraptor.create_hunt",
        VelociraptorContainmentActuator::canonical_arguments_for_intent(&v_intent),
        &v_intent.target,
        "sess-cross-v",
        BlastRadiusTier::HighImpact,
        "CancelHunt",
        SecurityProfile::Balanced,
        now,
        now + TimeDelta::minutes(5),
    )
    .expect("v_req");
    let v_ticket = gate
        .issue_human_ticket(
            &v_req,
            ApprovalScope::AllowOnce,
            now + TimeDelta::minutes(5),
            "operator-alice",
        )
        .expect("v_ticket");
    let v_intent = ContainmentIntent {
        ticket_id: Some(v_ticket.ticket_id),
        ..v_intent
    };

    let v_applied = velo_a
        .apply(&v_intent, Some(&v_ticket))
        .await
        .expect("velo_a direct apply succeeds once");
    assert_eq!(v_applied.outcome, ContainmentOutcome::Applied);
    assert!(matches!(
        velo_b.apply(&v_intent, Some(&v_ticket)).await,
        Err(CoreError::ApprovalDenied { .. })
    ));
    let velo_restarted = VelociraptorContainmentActuator::new(velo_cfg.clone())
        .with_kill_switch(kill_switch.clone())
        .with_approval_gate(gate.clone());
    velo_restarted.connect().await.expect("connect restarted");
    assert!(matches!(
        velo_restarted.apply(&v_intent, Some(&v_ticket)).await,
        Err(CoreError::ApprovalDenied { .. })
    ));

    // Direct apply across SignedWebhook actuators fails closed on second use
    let w_intent = ContainmentIntent {
        intent_id: Uuid::now_v7(),
        actuator_kind: ActuatorKind::ExternalWebhook,
        operation_kind: "webhook.block_ip".to_owned(),
        target: "203.0.113.201".to_owned(),
        ttl_secs: Some(300),
        rollback_token: "rb-cross-w".to_owned(),
        parameters: BTreeMap::from([("action".to_owned(), "drop".to_owned())]),
        ticket_id: None,
    };
    let w_req = ApprovalRequest::new(
        "webhook.block_ip",
        VelociraptorContainmentActuator::canonical_arguments_for_intent(&w_intent),
        &w_intent.target,
        "sess-cross-w",
        BlastRadiusTier::HighImpact,
        "revert",
        SecurityProfile::Balanced,
        now,
        now + TimeDelta::minutes(5),
    )
    .expect("w_req");
    let w_ticket = gate
        .issue_human_ticket(
            &w_req,
            ApprovalScope::AllowOnce,
            now + TimeDelta::minutes(5),
            "operator-bob",
        )
        .expect("w_ticket");
    let w_intent = ContainmentIntent {
        ticket_id: Some(w_ticket.ticket_id),
        ..w_intent
    };
    wh_a.apply(&w_intent, Some(&w_ticket))
        .await
        .expect("wh_a direct apply succeeds once");
    assert!(matches!(
        wh_b.apply(&w_intent, Some(&w_ticket)).await,
        Err(CoreError::ApprovalDenied { .. })
    ));
    let wh_restarted = SignedWebhookContainmentActuator::new(wh_cfg)
        .expect("wh_restarted")
        .with_kill_switch(kill_switch.clone())
        .with_approval_gate(gate.clone());
    assert!(matches!(
        wh_restarted.apply(&w_intent, Some(&w_ticket)).await,
        Err(CoreError::ApprovalDenied { .. })
    ));

    // Direct apply across SuricataSocket actuators (Unix) fails closed on second use
    #[cfg(unix)]
    {
        use ikshaka_ingest::suricata::SuricataSocketContainmentActuator;

        let sur_a = SuricataSocketContainmentActuator::new(&sur_sock)
            .with_kill_switch(kill_switch.clone())
            .with_approval_gate(gate.clone());
        let sur_b = SuricataSocketContainmentActuator::new(&sur_sock)
            .with_kill_switch(kill_switch.clone())
            .with_approval_gate(gate.clone());

        let s_intent = ContainmentIntent {
            intent_id: Uuid::now_v7(),
            actuator_kind: ActuatorKind::SuricataSocket,
            operation_kind: "suricata.add_hostbit".to_owned(),
            target: "203.0.113.202".to_owned(),
            ttl_secs: Some(300),
            rollback_token: "rb-cross-s".to_owned(),
            parameters: BTreeMap::from([("hostbit".to_owned(), "ikshaka_cross".to_owned())]),
            ticket_id: None,
        };
        let s_req = ApprovalRequest::new(
            "suricata.add_hostbit",
            serde_json::json!({
                "ip": "203.0.113.202",
                "ttl_secs": 300,
                "parameters": {"hostbit": "ikshaka_cross"}
            }),
            "203.0.113.202",
            "sess-cross-s",
            BlastRadiusTier::LowReversible,
            "remove-hostbit",
            SecurityProfile::Balanced,
            now,
            now + TimeDelta::minutes(5),
        )
        .expect("s_req");
        let s_ticket = gate
            .issue_human_ticket(
                &s_req,
                ApprovalScope::AllowOnce,
                now + TimeDelta::minutes(5),
                "operator-alice",
            )
            .expect("s_ticket");
        let s_intent = ContainmentIntent {
            ticket_id: Some(s_ticket.ticket_id),
            ..s_intent
        };

        sur_a
            .apply(&s_intent, Some(&s_ticket))
            .await
            .expect("sur_a direct apply succeeds once");
        assert!(matches!(
            sur_b.apply(&s_intent, Some(&s_ticket)).await,
            Err(CoreError::ApprovalDenied { .. })
        ));
    }

    // 2. HybridEgressGate consuming an AllowOnce ticket blocks replay on actuators
    let hybrid = HybridEgressGate::new(gate.clone());
    let art_id = ArtifactId::from_bytes(b"clean-png-payload");
    let manifest = ArtifactManifest {
        artifact_id: art_id.clone(),
        media_kind: MediaKind::Image,
        mime_type: "image/png".to_owned(),
        byte_len: 17,
        created_at: now,
        metadata: BTreeMap::new(),
        keyframe_refs: Vec::new(),
        bounded_preview: None,
    };
    let mut h_req = ApprovalRequest::new(
        "hybrid.egress_image",
        serde_json::json!({"target": art_id.as_str(), "parameters": {}}),
        art_id.as_str(),
        "sess-hybrid-replay",
        BlastRadiusTier::HighImpact,
        "none",
        SecurityProfile::Balanced,
        now,
        now + TimeDelta::minutes(5),
    )
    .expect("h_req");
    h_req.artifact_sha256 = Some(art_id.clone());
    let h_ticket = gate
        .issue_human_ticket(
            &h_req,
            ApprovalScope::AllowOnce,
            now + TimeDelta::minutes(5),
            "operator-alice",
        )
        .expect("h_ticket");
    hybrid
        .validate_hybrid_artifact_egress(&manifest, Some(&h_req), Some(&h_ticket), true)
        .expect("HybridEgressGate consumes ticket");
    let h_intent = ContainmentIntent {
        intent_id: Uuid::now_v7(),
        actuator_kind: ActuatorKind::ExternalWebhook,
        operation_kind: "hybrid.egress_image".to_owned(),
        target: art_id.as_str().to_owned(),
        ttl_secs: None,
        rollback_token: "rb-h".to_owned(),
        parameters: BTreeMap::new(),
        ticket_id: Some(h_ticket.ticket_id),
    };
    assert!(matches!(
        wh_a.apply(&h_intent, Some(&h_ticket)).await,
        Err(CoreError::ApprovalDenied { .. })
    ));

    // 3. ContainmentCoordinator::execute_containment succeeds ONCE, then blocks actuator_a/b and coord
    let c_intent = ContainmentIntent {
        intent_id: Uuid::now_v7(),
        actuator_kind: ActuatorKind::VelociraptorHunt,
        operation_kind: "velociraptor.create_hunt".to_owned(),
        target: "C.coord-once".to_owned(),
        ttl_secs: Some(300),
        rollback_token: "rb-coord-once".to_owned(),
        parameters: BTreeMap::from([("artifact".to_owned(), "Linux.Sys.Users".to_owned())]),
        ticket_id: None,
    };
    let c_req = ApprovalRequest::new(
        "velociraptor.create_hunt",
        VelociraptorContainmentActuator::canonical_arguments_for_intent(&c_intent),
        &c_intent.target,
        "sess-coord-once",
        BlastRadiusTier::HighImpact,
        "CancelHunt",
        SecurityProfile::Balanced,
        now,
        now + TimeDelta::minutes(5),
    )
    .expect("c_req");
    let c_ticket = gate
        .issue_human_ticket(
            &c_req,
            ApprovalScope::AllowOnce,
            now + TimeDelta::minutes(5),
            "operator-alice",
        )
        .expect("c_ticket");
    let c_intent = ContainmentIntent {
        ticket_id: Some(c_ticket.ticket_id),
        ..c_intent
    };

    let c_applied = coord
        .execute_containment(&velo_a, &c_intent, &c_req, Some(&c_ticket))
        .await
        .expect("coordinator executes once");
    assert_eq!(c_applied.outcome, ContainmentOutcome::Applied);
    assert_eq!(gate.active_coordinated_dispatch_count(), 0);
    assert!(matches!(
        velo_a.apply(&c_intent, Some(&c_ticket)).await,
        Err(CoreError::ApprovalDenied { .. })
    ));
    assert!(matches!(
        velo_b.apply(&c_intent, Some(&c_ticket)).await,
        Err(CoreError::ApprovalDenied { .. })
    ));
    assert!(matches!(
        coord
            .execute_containment(&velo_b, &c_intent, &c_req, Some(&c_ticket))
            .await,
        Err(CoreError::ApprovalDenied { .. })
    ));

    // 4. Mid-flight KillSwitch abort on ContainmentCoordinator leaves AllowOnce consumed & un-replayable
    {
        let mut st = state.lock().await;
        st.create_delay_ms = 250;
    }
    let mid_intent = ContainmentIntent {
        intent_id: Uuid::now_v7(),
        actuator_kind: ActuatorKind::VelociraptorHunt,
        operation_kind: "velociraptor.create_hunt".to_owned(),
        target: "C.midflight-noreplay".to_owned(),
        ttl_secs: Some(300),
        rollback_token: "rb-mid-noreplay".to_owned(),
        parameters: BTreeMap::from([("artifact".to_owned(), "Linux.Sys.Net".to_owned())]),
        ticket_id: None,
    };
    let mid_req = ApprovalRequest::new(
        "velociraptor.create_hunt",
        VelociraptorContainmentActuator::canonical_arguments_for_intent(&mid_intent),
        &mid_intent.target,
        "sess-mid-noreplay",
        BlastRadiusTier::HighImpact,
        "CancelHunt",
        SecurityProfile::Balanced,
        now,
        now + TimeDelta::minutes(5),
    )
    .expect("mid_req");
    let mid_ticket = gate
        .issue_human_ticket(
            &mid_req,
            ApprovalScope::AllowOnce,
            now + TimeDelta::minutes(5),
            "operator-alice",
        )
        .expect("mid_ticket");
    let mid_intent = ContainmentIntent {
        ticket_id: Some(mid_ticket.ticket_id),
        ..mid_intent
    };

    let ks_clone = kill_switch.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        ks_clone.trigger(
            KillTriggerSource::HotkeyCtrlShiftK,
            Some("operator-alice".to_owned()),
            "midflight abort test".to_owned(),
        );
    });
    let mid_res = coord
        .execute_containment(&velo_a, &mid_intent, &mid_req, Some(&mid_ticket))
        .await
        .expect("midflight abort returns AbortedByKillSwitch");
    assert_eq!(mid_res.outcome, ContainmentOutcome::AbortedByKillSwitch);
    assert_eq!(gate.active_coordinated_dispatch_count(), 0);

    kill_switch.reset("operator-alice").expect("reset ks");
    assert!(matches!(
        velo_b.apply(&mid_intent, Some(&mid_ticket)).await,
        Err(CoreError::ApprovalDenied { .. })
    ));
    assert!(matches!(
        coord
            .execute_containment(&velo_b, &mid_intent, &mid_req, Some(&mid_ticket))
            .await,
        Err(CoreError::ApprovalDenied { .. })
    ));

    #[cfg(unix)]
    {
        let _ = sur_shutdown.send(());
        let _ = sur_srv.await;
    }
    let _ = wh_shutdown.send(());
    wh_srv.await.expect("wh srv stopped");
    let _ = velo_shutdown.send(());
    velo_srv.await.expect("velo srv stopped");
}
