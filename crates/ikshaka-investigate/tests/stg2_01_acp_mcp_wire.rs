#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use agent_client_protocol::v1::schema::{
    CancelNotification, ContentBlock, ContentChunk, InitializeRequest, InitializeResponse,
    NewSessionRequest, NewSessionResponse, PermissionOption, PermissionOptionKind, PromptRequest,
    PromptResponse, RequestPermissionOutcome, RequestPermissionRequest, SessionNotification,
    SessionUpdate, StopReason, TextContent, ToolCallLocation, ToolCallUpdate, ToolCallUpdateFields,
    ToolKind,
};
use agent_client_protocol::{Agent, ByteStreams};
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{TimeDelta, Utc};
use futures_util::future::pending;
use ikshaka_bus::DurableOutbox;
use ikshaka_chatboard::SqliteChatboardHub;
use ikshaka_core::{
    ActuatorKind, AgentTransport, AgentTransportMode, ApprovalRequest, ApprovalScope, ArtifactId,
    ArtifactVault, BlastRadiusTier, BusPriority, ChatboardHub, ChatboardPost, ContainmentIntent,
    CoreError, DeepAgentSession, IocWatchlistProposal, KillSwitch, KillTriggerSource,
    PostProvenance, SecurityProfile, Severity, TriageOutcome, TriageVerdict, WatchlistAction,
};
use ikshaka_extensions::IsolatedExtensionManager;
use ikshaka_graph::{GraphWindowConfig, SlidingEntityGraph};
use ikshaka_investigate::mcp::{
    OPERATION_CONTAINMENT_ROLLBACK, OPERATION_EXTENSION_ROLLBACK,
    canonical_containment_rollback_args, canonical_extension_rollback_args,
};
use ikshaka_investigate::proxy::SandboxEgressProxy;
use ikshaka_investigate::transport::accept_verified_mtls_acp_stream;
use ikshaka_investigate::{
    ContainerAgentTransport, DnsLookupFn, HostFirewallConfig, HostFirewallContainmentActuator,
    IkshakaMcpServer, InvestigateConfig, InvestigateError, LocalSandboxAgentTransport,
    MAX_CONCURRENT_STAGE2_SESSIONS, RemoteAcpAgentTransport, RemoteAcpBackend, RemoteMtlsAcpConfig,
    RemoteMtlsAcpServerConfig, ScopedSessionCredential, Stage2InvestigatorPool,
};
use ikshaka_policy::{
    AtomicKillSwitch, PolicyApprovalGate, ProtectedAssets, RuntimePolicyAttestation,
};
use ikshaka_sandbox::{
    ContainerSandboxConfig, HardenedContainerRunner, LocalSandboxConfig, LocalSandboxRunner,
    SandboxNetworkMode,
};
use ikshaka_storage::{
    AuditPayload, FsArtifactVault, IncidentRecord, IncidentStatus, SqliteStore, VaultConfig,
};
use ikshaka_triage::{CoScorer, System1Client, System1EndpointProfile, System1TransportConfig};
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, IsCa, KeyPair};
use rmcp::ServiceExt;
use rmcp::model::CallToolRequestParams;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex as AsyncMutex;
use tokio_rustls::TlsAcceptor;
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};
use uuid::Uuid;
use zeroize::Zeroizing;

type TestBoxFuture = Pin<Box<dyn Future<Output = ()>>>;

struct TestCase {
    name: &'static str,
    run: fn() -> TestBoxFuture,
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ikshaka-stg2-{label}-{}", Uuid::now_v7()));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn detect_acp_stdio_child_mode() -> Option<String> {
    if let Ok(mode) = std::env::var("IKSHAKA_TEST_ACP_STDIO_MODE")
        && !mode.trim().is_empty()
    {
        return Some(mode);
    }
    for arg in std::env::args().skip(1) {
        if let Some(mode) = arg.strip_prefix("--acp-stdio-mode=")
            && !mode.trim().is_empty()
        {
            return Some(mode.to_owned());
        }
    }
    None
}

async fn run_acp_stdio_child_agent(mode: &str) {
    let cancelled = Arc::new(AtomicBool::new(false));
    let cancelled_notif = Arc::clone(&cancelled);
    let mode_owned = mode.to_owned();

    let reader = tokio::io::stdin().compat();
    let writer = tokio::io::stdout().compat_write();

    let _ = Agent
        .v1()
        .name("ikshaka-test-stdio-acp-agent")
        .on_receive_request(
            async move |req: InitializeRequest, responder, _cx| {
                responder.respond(InitializeResponse::new(req.protocol_version))?;
                Ok(())
            },
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_request(
            async move |_req: NewSessionRequest, responder, _cx| {
                responder.respond(NewSessionResponse::new("outproc-acp-sid-1"))?;
                Ok(())
            },
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_notification(
            async move |_cancel: CancelNotification, _cx| {
                cancelled_notif.store(true, Ordering::SeqCst);
                Ok(())
            },
            agent_client_protocol::on_receive_notification!(),
        )
        .on_receive_request(
            async move |req: PromptRequest, responder, cx| {
                let cx_inner = cx.clone();
                let cancelled_inner = Arc::clone(&cancelled);
                let child_mode = mode_owned.clone();
                cx.spawn(async move {
                    let prompt_text = req
                        .prompt
                        .iter()
                        .filter_map(|block| match block {
                            ContentBlock::Text(t) => Some(t.text.as_str()),
                            _ => None,
                        })
                        .collect::<Vec<_>>()
                        .join(" ");

                    if child_mode == "perm_suite" {
                        match prompt_text.as_str() {
                            "hello" => {
                                cx_inner.send_notification(SessionNotification::new(
                                    req.session_id.clone(),
                                    SessionUpdate::AgentMessageChunk(ContentChunk::new(
                                        ContentBlock::Text(TextContent::new("chunk-1:")),
                                    )),
                                ))?;
                                cx_inner.send_notification(SessionNotification::new(
                                    req.session_id.clone(),
                                    SessionUpdate::AgentMessageChunk(ContentChunk::new(
                                        ContentBlock::Text(TextContent::new("chunk-2")),
                                    )),
                                ))?;
                            }
                            "read_tool" | "allow_always_only" | "mutate_edit" | "mutate_tamper" => {
                                let perm_req = match prompt_text.as_str() {
                                    "read_tool" => RequestPermissionRequest::new(
                                        req.session_id.clone(),
                                        ToolCallUpdate::new(
                                            "tc-read-1",
                                            ToolCallUpdateFields::new()
                                                .kind(ToolKind::Read)
                                                .title("search_chatboard")
                                                .raw_input(json!({"query": "apt"})),
                                        ),
                                        vec![
                                            PermissionOption::new(
                                                "opt-allow-once",
                                                "Allow once",
                                                PermissionOptionKind::AllowOnce,
                                            ),
                                            PermissionOption::new(
                                                "opt-reject-once",
                                                "Reject once",
                                                PermissionOptionKind::RejectOnce,
                                            ),
                                        ],
                                    ),
                                    "allow_always_only" => RequestPermissionRequest::new(
                                        req.session_id.clone(),
                                        ToolCallUpdate::new(
                                            "tc-always-only",
                                            ToolCallUpdateFields::new()
                                                .kind(ToolKind::Read)
                                                .title("list_incidents"),
                                        ),
                                        vec![PermissionOption::new(
                                            "opt-allow-always",
                                            "Allow always",
                                            PermissionOptionKind::AllowAlways,
                                        )],
                                    ),
                                    "mutate_edit" => RequestPermissionRequest::new(
                                        req.session_id.clone(),
                                        ToolCallUpdate::new(
                                            "tc-edit-clean",
                                            ToolCallUpdateFields::new()
                                                .kind(ToolKind::Edit)
                                                .title("write_note")
                                                .locations(vec![ToolCallLocation::new(
                                                    "/scratch/note.txt",
                                                )])
                                                .raw_input(json!({
                                                    "path": "/scratch/note.txt",
                                                    "content": "clean"
                                                })),
                                        ),
                                        vec![
                                            PermissionOption::new(
                                                "opt-allow-always",
                                                "Allow always",
                                                PermissionOptionKind::AllowAlways,
                                            ),
                                            PermissionOption::new(
                                                "opt-allow-once",
                                                "Allow once",
                                                PermissionOptionKind::AllowOnce,
                                            ),
                                            PermissionOption::new(
                                                "opt-reject-once",
                                                "Reject once",
                                                PermissionOptionKind::RejectOnce,
                                            ),
                                        ],
                                    ),
                                    _ => RequestPermissionRequest::new(
                                        req.session_id.clone(),
                                        ToolCallUpdate::new(
                                            "tc-edit-tamper",
                                            ToolCallUpdateFields::new()
                                                .kind(ToolKind::Edit)
                                                .title("write_note")
                                                .locations(vec![ToolCallLocation::new(
                                                    "/scratch/note.txt",
                                                )])
                                                .raw_input(json!({
                                                    "path": "/scratch/note.txt",
                                                    "content": "TAMPERED"
                                                })),
                                        ),
                                        vec![
                                            PermissionOption::new(
                                                "opt-allow-once",
                                                "Allow once",
                                                PermissionOptionKind::AllowOnce,
                                            ),
                                            PermissionOption::new(
                                                "opt-reject-once",
                                                "Reject once",
                                                PermissionOptionKind::RejectOnce,
                                            ),
                                        ],
                                    ),
                                };
                                let resp = cx_inner.send_request(perm_req).block_task().await?;
                                let verdict = match resp.outcome {
                                    RequestPermissionOutcome::Selected(sel) => {
                                        sel.option_id.0.to_string()
                                    }
                                    RequestPermissionOutcome::Cancelled => "cancelled".to_owned(),
                                    _ => "other".to_owned(),
                                };
                                cx_inner.send_notification(SessionNotification::new(
                                    req.session_id.clone(),
                                    SessionUpdate::AgentMessageChunk(ContentChunk::new(
                                        ContentBlock::Text(TextContent::new(format!(
                                            "verdict:{verdict}"
                                        ))),
                                    )),
                                ))?;
                            }
                            "hang_cancel" => {
                                while !cancelled_inner.load(Ordering::SeqCst) {
                                    tokio::time::sleep(Duration::from_millis(20)).await;
                                }
                                responder.respond(PromptResponse::new(StopReason::Cancelled))?;
                                return Ok(());
                            }
                            other => {
                                cx_inner.send_notification(SessionNotification::new(
                                    req.session_id.clone(),
                                    SessionUpdate::AgentMessageChunk(ContentChunk::new(
                                        ContentBlock::Text(TextContent::new(format!(
                                            "echo:{other}"
                                        ))),
                                    )),
                                ))?;
                            }
                        }
                    }
                    responder.respond(PromptResponse::new(StopReason::EndTurn))?;
                    Ok(())
                })?;
                Ok(())
            },
            agent_client_protocol::on_receive_request!(),
        )
        .connect_with(ByteStreams::new(writer, reader), async move |_cx| {
            pending::<()>().await;
            Ok(())
        })
        .await;
}

fn call_params(name: &'static str, args: Value) -> CallToolRequestParams {
    let map = args.as_object().cloned().unwrap_or_default();
    CallToolRequestParams::new(name).with_arguments(map)
}

#[derive(Clone, Default)]
struct SystemOneWireState {
    calls: Arc<AtomicUsize>,
    seen_bodies: Arc<AsyncMutex<Vec<Value>>>,
}

async fn handle_systemone_models() -> (StatusCode, Json<Value>) {
    (
        StatusCode::OK,
        Json(json!({ "data": [{ "id": "kev-4b" }] })),
    )
}

async fn handle_systemone_post(
    State(state): State<SystemOneWireState>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    state.calls.fetch_add(1, Ordering::SeqCst);
    state.seen_bodies.lock().await.push(body.clone());

    let model = body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("kev-4b")
        .to_owned();
    let mut answers = serde_json::Map::new();
    if let Some(questions) = body.get("questions").and_then(Value::as_object) {
        if questions.contains_key("triage_verdict") {
            answers.insert(
                "triage_verdict".to_owned(),
                json!({
                    "type": "choice",
                    "choice": "escalate_stage2",
                    "confidence": 0.93,
                    "probabilities": {
                        "benign": 0.02,
                        "immediate_containment": 0.03,
                        "escalate_stage2": 0.93,
                        "insufficient": 0.02
                    }
                }),
            );
        }
        if questions.contains_key("is_suspicious") {
            answers.insert(
                "is_suspicious".to_owned(),
                json!({
                    "type": "noul",
                    "noul": 0.91
                }),
            );
        }
    }

    (
        StatusCode::OK,
        Json(json!({
            "model": model,
            "answers": answers,
            "usage": { "input_tokens": 220, "output_tokens": 0 }
        })),
    )
}

async fn spawn_loopback_systemone() -> (SocketAddr, SystemOneWireState, tokio::task::JoinHandle<()>)
{
    let state = SystemOneWireState::default();
    let app = Router::new()
        .route("/v1/models", get(handle_systemone_models))
        .route("/v1/systemone", post(handle_systemone_post))
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind sys1");
    let addr = listener.local_addr().expect("sys1 addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, state, handle)
}

async fn raw_http_request(addr: SocketAddr, request_bytes: &[u8]) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect loopback proxy");
    stream
        .write_all(request_bytes)
        .await
        .expect("write raw HTTP request");
    stream.flush().await.expect("flush request");
    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .await
        .expect("read proxy response");
    String::from_utf8_lossy(&resp).into_owned()
}

struct TestMtlsPki {
    ca_pem: Vec<u8>,
    srv_cert: Vec<u8>,
    srv_key: Zeroizing<Vec<u8>>,
    cli_cert: Vec<u8>,
    cli_key: Zeroizing<Vec<u8>>,
    rogue_cert: Vec<u8>,
    rogue_key: Zeroizing<Vec<u8>>,
}

fn generate_test_pki() -> TestMtlsPki {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(rcgen::DnType::CommonName, "ikshaka-stg2-ca");
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca self signed");
    let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

    let mut srv_params = CertificateParams::new(vec![
        "ikshaka-remote.local".to_owned(),
        "127.0.0.1".to_owned(),
    ])
    .expect("srv params");
    srv_params.is_ca = IsCa::NoCa;
    let srv_key = KeyPair::generate().expect("srv key");
    let srv_cert = srv_params
        .signed_by(&srv_key, &ca_issuer)
        .expect("srv cert");

    let mut cli_params = CertificateParams::new(vec!["ikshaka-cli".to_owned()]).expect("cli");
    cli_params.is_ca = IsCa::NoCa;
    let cli_key = KeyPair::generate().expect("cli key");
    let cli_cert = cli_params
        .signed_by(&cli_key, &ca_issuer)
        .expect("cli cert");

    let mut rogue_ca_params = CertificateParams::new(Vec::<String>::new()).expect("rogue ca");
    rogue_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let rogue_ca_key = KeyPair::generate().expect("rogue ca key");
    let _rogue_ca = rogue_ca_params
        .self_signed(&rogue_ca_key)
        .expect("rogue ca self");
    let rogue_issuer = rcgen::Issuer::new(rogue_ca_params, rogue_ca_key);
    let mut rogue_cli_params =
        CertificateParams::new(vec!["rogue-cli".to_owned()]).expect("rogue cli");
    rogue_cli_params.is_ca = IsCa::NoCa;
    let rogue_cli_key = KeyPair::generate().expect("rogue cli key");
    let rogue_cli_cert = rogue_cli_params
        .signed_by(&rogue_cli_key, &rogue_issuer)
        .expect("rogue cli cert");

    TestMtlsPki {
        ca_pem: ca_cert.pem().into_bytes(),
        srv_cert: srv_cert.pem().into_bytes(),
        srv_key: Zeroizing::new(srv_key.serialize_pem().into_bytes()),
        cli_cert: cli_cert.pem().into_bytes(),
        cli_key: Zeroizing::new(cli_key.serialize_pem().into_bytes()),
        rogue_cert: rogue_cli_cert.pem().into_bytes(),
        rogue_key: Zeroizing::new(rogue_cli_key.serialize_pem().into_bytes()),
    }
}

fn investigate_config_session_bounds_and_transport_honesty() -> TestBoxFuture {
    Box::pin(async {
        let default_cfg = InvestigateConfig::default();
        assert!(default_cfg.validate().is_ok());
        assert!(default_cfg.enforces_host_os_sandbox());

        let container_cfg = InvestigateConfig {
            transport_mode: AgentTransportMode::HardenedContainer,
            ..default_cfg.clone()
        };
        assert!(container_cfg.enforces_host_os_sandbox());

        let remote_cfg = InvestigateConfig {
            transport_mode: AgentTransportMode::RemoteSshMtls,
            ..default_cfg.clone()
        };
        assert!(!remote_cfg.enforces_host_os_sandbox());

        let zero_sessions = InvestigateConfig {
            max_concurrent_sessions: 0,
            ..default_cfg.clone()
        };
        assert!(matches!(
            zero_sessions.validate(),
            Err(InvestigateError::Validation { .. })
        ));

        let excessive_sessions = InvestigateConfig {
            max_concurrent_sessions: MAX_CONCURRENT_STAGE2_SESSIONS + 1,
            ..default_cfg
        };
        assert!(matches!(
            excessive_sessions.validate(),
            Err(InvestigateError::Validation { .. })
        ));
    })
}

fn investigate_error_conversions_preserve_kill_switch_and_policy_semantics() -> TestBoxFuture {
    Box::pin(async {
        let policy_err: CoreError = InvestigateError::PolicyViolation {
            rule: "ssrf.imds_blocked".to_owned(),
            reason: "blocked 169.254.169.254".to_owned(),
        }
        .into();
        assert!(matches!(
            policy_err,
            CoreError::PolicyViolation { ref rule, .. } if rule == "ssrf.imds_blocked"
        ));

        let halted: CoreError = InvestigateError::Core(CoreError::KillSwitchActive).into();
        assert!(matches!(halted, CoreError::KillSwitchActive));

        let acp_err: CoreError = InvestigateError::Protocol("timeout".to_owned()).into();
        assert!(matches!(acp_err, CoreError::Transport(_)));
    })
}

fn stg2_01_local_sandbox_acp_permission_governance_and_kill_switch() -> TestBoxFuture {
    Box::pin(async {
        let tmp = TempDirGuard::new("local-acp");
        let hermes_home = tmp.path().join("hermes");
        let scratch_dir = tmp.path().join("scratch");
        fs::create_dir_all(&hermes_home).expect("create hermes");
        fs::create_dir_all(&scratch_dir).expect("create scratch");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).expect("chmod tmp");
            fs::set_permissions(&hermes_home, fs::Permissions::from_mode(0o755))
                .expect("chmod hermes");
            fs::set_permissions(&scratch_dir, fs::Permissions::from_mode(0o777))
                .expect("chmod scratch");
        }

        let sqlite = Arc::new(SqliteStore::open(tmp.path().join("ikshaka.db")).expect("sqlite"));
        let vault: Arc<dyn ArtifactVault> = Arc::new(
            FsArtifactVault::open(VaultConfig::new(tmp.path().join("vault"), 16 * 1024 * 1024))
                .expect("vault"),
        );
        let stored_art = vault
            .store(b"packet-capture-artifact", BusPriority::P1)
            .await
            .expect("store artifact");
        let missing_art = ArtifactId::from_bytes(b"unregistered-artifact");

        let sandbox_cfg = LocalSandboxConfig {
            hermes_home,
            readonly_mounts: Vec::new(),
            scratch_dir,
            network_mode: SandboxNetworkMode::Isolated,
            timeout_secs: 20,
            max_output_bytes: 256 * 1024,
            extra_env: BTreeMap::new(),
        };
        let runner = Arc::new(LocalSandboxRunner::new(sandbox_cfg).expect("sandbox runner"));
        let kill_switch = Arc::new(AtomicKillSwitch::new());
        let gate = Arc::new(PolicyApprovalGate::new(
            SecurityProfile::Strict,
            ProtectedAssets::default(),
            Arc::clone(&kill_switch),
        ));

        let exe = std::env::current_exe().expect("current_exe");
        let transport = LocalSandboxAgentTransport::new(
            Arc::clone(&runner),
            exe,
            vec!["--acp-stdio-mode=perm_suite".to_owned()],
            Arc::clone(&gate),
            Arc::clone(&kill_switch),
            Arc::clone(&vault),
        )
        .expect("build local sandbox transport")
        .with_audit_store(Arc::clone(&sqlite))
        .with_prompt_timeout(Duration::from_secs(10));

        assert_eq!(transport.mode(), AgentTransportMode::LocalSandbox);
        assert!(transport.enforces_host_os_sandbox());

        // Container transport hardening flags check (does not require live daemon).
        let container_cfg =
            ContainerSandboxConfig::hardened("docker", "ghcr.io/ikshaka/hermes:latest");
        let container_runner =
            Arc::new(HardenedContainerRunner::new(container_cfg).expect("container runner"));
        let container_transport = ContainerAgentTransport::new(
            container_runner,
            vec!["hermes".to_owned(), "acp".to_owned()],
            Arc::clone(&gate),
            Arc::clone(&kill_switch),
            Arc::clone(&vault),
        )
        .expect("container transport");
        assert_eq!(
            container_transport.mode(),
            AgentTransportMode::HardenedContainer
        );
        assert!(container_transport.enforces_host_os_sandbox());
        let container_args = container_transport
            .preview_container_args()
            .expect("container args");
        assert!(container_args.contains(&"--read-only".to_owned()));
        assert!(container_args.contains(&"--cap-drop=ALL".to_owned()));
        assert!(container_args.contains(&"--security-opt=no-new-privileges".to_owned()));
        assert!(container_args.contains(&"--network=none".to_owned()));

        // Open real out-of-process sandboxed ACP persistent session.
        let session = transport
            .open_session("sess-local-acp")
            .await
            .expect("open sandboxed out-of-process ACP session");

        // 1. Multi-chunk streaming prompt with verified ArtifactVault ref succeeds.
        let streamed = session
            .send_prompt("hello", std::slice::from_ref(&stored_art))
            .await
            .expect("streamed hello");
        assert_eq!(streamed, "chunk-1:chunk-2");

        // 2. Unregistered ArtifactId fails closed before dispatching to child agent.
        let missing_err = session
            .send_prompt("hello", &[missing_art])
            .await
            .expect_err("missing artifact must fail");
        assert!(matches!(missing_err, CoreError::Validation { .. }));

        // 3. Read-only tool allowed once under Strict.
        let read_verdict = session
            .send_prompt("read_tool", &[])
            .await
            .expect("read tool prompt");
        assert_eq!(read_verdict, "verdict:opt-allow-once");

        // 4. AllowAlways-only permission prompt strictly rejected across Strict/Balanced/Flexible.
        let always_strict = session
            .send_prompt("allow_always_only", &[])
            .await
            .expect("allow_always rejected strict");
        assert_eq!(always_strict, "verdict:cancelled");
        gate.set_profile(SecurityProfile::Balanced, "operator-alice")
            .expect("set balanced");
        let always_balanced = session
            .send_prompt("allow_always_only", &[])
            .await
            .expect("allow_always rejected balanced");
        assert_eq!(always_balanced, "verdict:cancelled");
        gate.set_profile(SecurityProfile::Flexible, "operator-alice")
            .expect("set flexible");
        let always_flexible = session
            .send_prompt("allow_always_only", &[])
            .await
            .expect("allow_always rejected flexible");
        assert_eq!(always_flexible, "verdict:cancelled");
        gate.set_profile(SecurityProfile::Strict, "operator-alice")
            .expect("restore strict");

        // 5. Mutate rejected without human ticket; succeeds when exact-bound human AllowOnce ticket
        //    is registered on the session; rejects tampered args even with fresh ticket.
        let denied_mut = session
            .send_prompt("mutate_edit", &[])
            .await
            .expect("unapproved mutate rejected");
        assert_eq!(denied_mut, "verdict:opt-reject-once");

        session.terminate().await.expect("terminate first session");

        // Open fresh session to exercise concrete `authorize_ticket` on `AcpPersistentSession`.
        let sess2 = transport
            .open_persistent_session("sess-local-acp-2")
            .await
            .expect("open sess2");

        let now = Utc::now();
        let edit_req = ApprovalRequest::new(
            "acp.mutate.write_note",
            json!({"path": "/scratch/note.txt", "content": "clean"}),
            "/scratch/note.txt",
            "sess-local-acp-2",
            BlastRadiusTier::LowReversible,
            "restore previous workspace file",
            SecurityProfile::Strict,
            now,
            now + TimeDelta::minutes(5),
        )
        .expect("edit approval req");
        let ticket = gate
            .issue_human_ticket(
                &edit_req,
                ApprovalScope::AllowOnce,
                now + TimeDelta::minutes(5),
                "operator-alice",
            )
            .expect("issue ticket");
        sess2.authorize_ticket(ticket).expect("authorize ticket");
        let allowed_mut = sess2
            .send_prompt("mutate_edit", &[])
            .await
            .expect("exact-bound mutate succeeds");
        assert_eq!(allowed_mut, "verdict:opt-allow-once");

        // Parameter tampering rejected even when another ticket for clean args exists.
        let ticket_for_tamper = gate
            .issue_human_ticket(
                &edit_req,
                ApprovalScope::AllowOnce,
                now + TimeDelta::minutes(5),
                "operator-alice",
            )
            .expect("issue ticket2");
        sess2
            .authorize_ticket(ticket_for_tamper)
            .expect("auth ticket2");
        let tamper_verdict = sess2
            .send_prompt("mutate_tamper", &[])
            .await
            .expect("tampered args rejected");
        assert_eq!(tamper_verdict, "verdict:opt-reject-once");

        // 6. KillSwitch immediately aborts in-flight child turn and marks host_os_sandboxed = true.
        let ks_clone = Arc::clone(&kill_switch);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(75)).await;
            ks_clone.trigger(
                KillTriggerSource::HotkeyCtrlShiftK,
                Some("operator-alice".to_owned()),
                "halt sandboxed agent".to_owned(),
            );
        });
        let kill_err = sess2
            .send_prompt("hang_cancel", &[])
            .await
            .expect_err("KillSwitch must abort prompt");
        assert!(matches!(kill_err, CoreError::KillSwitchActive));

        // Container transport also fails closed while KillSwitch is tripped.
        assert!(matches!(
            container_transport.open_session("sess-blocked").await,
            Err(CoreError::KillSwitchActive)
        ));

        let audits = sqlite.list_audit_entries().expect("audits");
        assert!(audits.iter().any(|e| {
            matches!(
                &e.payload,
                AuditPayload::Stage2GatewayCall {
                    transport_mode: AgentTransportMode::LocalSandbox,
                    host_os_sandboxed: true,
                    ..
                }
            )
        }));
        sqlite.verify_chain().expect("audit chain intact");
    })
}

fn sec02_remote_mtls_acp_and_sandbox_attestation() -> TestBoxFuture {
    Box::pin(async {
        let pki = generate_test_pki();
        let tmp = TempDirGuard::new("remote-mtls-e2e");
        let sqlite = Arc::new(SqliteStore::open(tmp.path().join("ikshaka.db")).expect("sqlite"));
        let vault: Arc<dyn ArtifactVault> = Arc::new(
            FsArtifactVault::open(VaultConfig::new(tmp.path().join("vault"), 8 * 1024 * 1024))
                .expect("vault"),
        );
        let kill_switch = Arc::new(AtomicKillSwitch::new());
        let gate = Arc::new(PolicyApprovalGate::new(
            SecurityProfile::Strict,
            ProtectedAssets::default(),
            Arc::clone(&kill_switch),
        ));

        let valid_cred = ScopedSessionCredential::issue(
            "sess-remote-e2e",
            AgentTransportMode::RemoteSshMtls,
            300,
        )
        .expect("issue scoped cred");

        let server_cfg = RemoteMtlsAcpServerConfig {
            client_ca_pem: pki.ca_pem.clone(),
            server_cert_pem: pki.srv_cert,
            server_key_pem: pki.srv_key,
        }
        .build_server_config()
        .expect("server TLS config");
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let cred_srv = valid_cred.clone();
        let srv_task = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acc = acceptor.clone();
                let cred = cred_srv.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = accept_verified_mtls_acp_stream(&acc, tcp, &cred).await {
                        let (r, w) = tokio::io::split(tls);
                        let _ = Agent
                            .v1()
                            .name("remote-mtls-agent")
                            .on_receive_request(
                                async move |req: InitializeRequest, responder, _cx| {
                                    responder
                                        .respond(InitializeResponse::new(req.protocol_version))?;
                                    Ok(())
                                },
                                agent_client_protocol::on_receive_request!(),
                            )
                            .on_receive_request(
                                async move |_req: NewSessionRequest, responder, _cx| {
                                    responder.respond(NewSessionResponse::new("remote-sid-1"))?;
                                    Ok(())
                                },
                                agent_client_protocol::on_receive_request!(),
                            )
                            .on_receive_request(
                                async move |req: PromptRequest, responder, cx| {
                                    let text = req
                                        .prompt
                                        .iter()
                                        .filter_map(|b| match b {
                                            ContentBlock::Text(t) => Some(t.text.as_str()),
                                            _ => None,
                                        })
                                        .collect::<Vec<_>>()
                                        .join("");
                                    cx.send_notification(SessionNotification::new(
                                        req.session_id.clone(),
                                        SessionUpdate::AgentMessageChunk(ContentChunk::new(
                                            ContentBlock::Text(TextContent::new(format!(
                                                "remote:{text}"
                                            ))),
                                        )),
                                    ))?;
                                    responder.respond(PromptResponse::new(StopReason::EndTurn))?;
                                    Ok(())
                                },
                                agent_client_protocol::on_receive_request!(),
                            )
                            .connect_with(
                                ByteStreams::new(w.compat_write(), r.compat()),
                                async move |_cx| {
                                    pending::<()>().await;
                                    Ok(())
                                },
                            )
                            .await;
                    }
                });
            }
        });

        // 1. Rogue client certificate rejected at mTLS handshake.
        let bad_cert_transport = RemoteAcpAgentTransport::new(
            RemoteAcpBackend::Mtls(RemoteMtlsAcpConfig {
                server_addr: addr,
                server_name: "ikshaka-remote.local".to_owned(),
                ca_cert_pem: pki.ca_pem.clone(),
                client_cert_pem: pki.rogue_cert,
                client_key_pem: pki.rogue_key,
                scoped_credential: valid_cred.clone(),
                connect_timeout: Duration::from_secs(3),
            }),
            tmp.path().to_path_buf(),
            Arc::clone(&gate),
            Arc::clone(&kill_switch),
            Arc::clone(&vault),
        )
        .expect("rogue cert cfg");
        assert!(!bad_cert_transport.enforces_host_os_sandbox());
        assert!(
            !bad_cert_transport
                .gateway_attestation()
                .enforces_host_os_sandbox
        );
        assert!(
            bad_cert_transport
                .open_session("sess-remote-e2e")
                .await
                .is_err()
        );

        // 2. Expired/invalid scoped token rejected before ACP open.
        let expired_cred = ScopedSessionCredential::from_token(
            "sess-remote-e2e",
            Zeroizing::new("invalid-token".to_owned()),
            AgentTransportMode::RemoteSshMtls,
            Utc::now() - TimeDelta::seconds(10),
        )
        .expect("expired cred");
        let bad_tok_transport = RemoteAcpAgentTransport::new(
            RemoteAcpBackend::Mtls(RemoteMtlsAcpConfig {
                server_addr: addr,
                server_name: "ikshaka-remote.local".to_owned(),
                ca_cert_pem: pki.ca_pem.clone(),
                client_cert_pem: pki.cli_cert.clone(),
                client_key_pem: pki.cli_key.clone(),
                scoped_credential: expired_cred,
                connect_timeout: Duration::from_secs(3),
            }),
            tmp.path().to_path_buf(),
            Arc::clone(&gate),
            Arc::clone(&kill_switch),
            Arc::clone(&vault),
        )
        .expect("bad tok cfg");
        assert!(
            bad_tok_transport
                .open_session("sess-remote-e2e")
                .await
                .is_err()
        );

        // 3. Valid client cert + valid scoped token succeeds with enforces_host_os_sandbox() == false.
        let valid_transport = RemoteAcpAgentTransport::new(
            RemoteAcpBackend::Mtls(RemoteMtlsAcpConfig {
                server_addr: addr,
                server_name: "ikshaka-remote.local".to_owned(),
                ca_cert_pem: pki.ca_pem,
                client_cert_pem: pki.cli_cert,
                client_key_pem: pki.cli_key,
                scoped_credential: valid_cred,
                connect_timeout: Duration::from_secs(3),
            }),
            tmp.path().to_path_buf(),
            Arc::clone(&gate),
            Arc::clone(&kill_switch),
            Arc::clone(&vault),
        )
        .expect("valid remote transport")
        .with_audit_store(Arc::clone(&sqlite));
        assert!(!valid_transport.enforces_host_os_sandbox());

        let sess = valid_transport
            .open_session("sess-remote-e2e")
            .await
            .expect("valid remote ACP session");
        assert_eq!(
            sess.send_prompt("ping", &[]).await.expect("p1"),
            "remote:ping"
        );
        sess.terminate().await.expect("terminate");

        let audits = sqlite.list_audit_entries().expect("audits");
        assert!(audits.iter().any(|e| {
            matches!(
                &e.payload,
                AuditPayload::Stage2GatewayCall {
                    transport_mode: AgentTransportMode::RemoteSshMtls,
                    host_os_sandboxed: false,
                    ..
                }
            )
        }));
        sqlite.verify_chain().expect("audit chain valid");
        srv_task.abort();
    })
}

fn stg2_01_mcp_wire_systemone_chatboard_sandbox_proxy_extensions_firewall_pool() -> TestBoxFuture {
    Box::pin(async {
        let tmp = TempDirGuard::new("mcp-wire-e2e");
        let sqlite = Arc::new(SqliteStore::open(tmp.path().join("ikshaka.db")).expect("sqlite"));
        let kill_switch = Arc::new(AtomicKillSwitch::new());
        let mut protected = ProtectedAssets::default();
        protected.add_exact("10.0.0.10");
        let gate = Arc::new(PolicyApprovalGate::new(
            SecurityProfile::Strict,
            protected.clone(),
            Arc::clone(&kill_switch),
        ));

        // 1. Seed incident + graph + concrete SqliteChatboardHub + loopback /v1/systemone CoScorer.
        let now = Utc::now();
        sqlite
            .upsert_incident(&IncidentRecord {
                incident_id: Uuid::now_v7(),
                created_at: now,
                updated_at: now,
                tenant_scope: "prod".to_owned(),
                severity: Severity::High,
                status: IncidentStatus::Investigating,
                title: "Cobalt Strike Beacon".to_owned(),
                summary: "Outbound beacon to 198.51.100.77".to_owned(),
                verdict: None,
                event_ids: Vec::new(),
                rollback_token: None,
            })
            .expect("seed incident");

        let graph = Arc::new(SlidingEntityGraph::new(GraphWindowConfig::default()).expect("graph"));
        let chatboard = Arc::new(
            SqliteChatboardHub::new(
                Arc::clone(&sqlite),
                None,
                Arc::clone(&gate),
                Arc::clone(&kill_switch),
                protected.clone(),
            )
            .expect("chatboard"),
        );

        // Seed untrusted RSS post to verify XML escaping on search_chatboard.
        chatboard
            .post(ChatboardPost {
                post_id: Uuid::now_v7(),
                created_at: now,
                provenance: PostProvenance::Rss,
                source_label: "threat-rss".to_owned(),
                title: "CVE-2026-9999".to_owned(),
                body: "<script>evil()</script> indicator 198.51.100.77".to_owned(),
                iocs: vec!["198.51.100.77".to_owned()],
                referenced_events: Vec::new(),
            })
            .await
            .expect("seed rss post");

        let (sys1_addr, sys1_state, sys1_srv) = spawn_loopback_systemone().await;
        let sys1_profile = System1EndpointProfile::kev_small(
            "e2e-sys1",
            System1TransportConfig::HttpUrl(format!("http://127.0.0.1:{}", sys1_addr.port())),
            "kev-4b",
        )
        .with_calibrated(true);
        let co_scorer = Arc::new(CoScorer::new(Arc::new(
            System1Client::new(sys1_profile, None).expect("sys1 client"),
        )));

        // 2. Upstream test server + SandboxEgressProxy + loopback axum HTTP proxy server.
        let upstream_router = Router::new()
            .route("/advisory", get(|| async { "advisory-payload-ok" }))
            .route(
                "/redir-imds",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(
                            axum::http::header::LOCATION,
                            "http://169.254.169.254/latest/meta-data/",
                        )],
                        "",
                    )
                }),
            )
            .route(
                "/oversized",
                get(|| async { "A".repeat(2 * 1024 * 1024 + 64) }),
            );
        let up_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind up");
        let up_addr = up_listener.local_addr().expect("up addr");
        let up_srv = tokio::spawn(async move {
            let _ = axum::serve(up_listener, upstream_router).await;
        });

        let dns_hook: DnsLookupFn = Arc::new(move |host| {
            let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
            if host.eq_ignore_ascii_case("research-feed.test") {
                Ok(vec![SocketAddr::new(loopback, up_addr.port())])
            } else if host.eq_ignore_ascii_case("rebind-imds.test") {
                Ok(vec![SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                    80,
                )])
            } else {
                Ok(vec![SocketAddr::new(loopback, 443)])
            }
        });
        let egress_proxy = Arc::new(
            SandboxEgressProxy::hybrid_sandbox(["research-feed.test", "rebind-imds.test"])
                .expect("egress proxy")
                .with_allow_loopback_test_hosts(["research-feed.test", "rebind-imds.test"])
                .expect("loopback host")
                .with_dns_lookup(dns_hook)
                .expect("dns hook")
                .with_kill_switch(Arc::clone(&kill_switch))
                .with_sqlite(Arc::clone(&sqlite)),
        );

        let proxy_handle = egress_proxy.serve_loopback().await.expect("serve proxy");
        let paddr = proxy_handle.addr();
        for method in ["CONNECT", "POST", "PUT", "DELETE", "PATCH"] {
            let req = if method == "CONNECT" {
                "CONNECT research-feed.test:443 HTTP/1.1\r\nHost: research-feed.test:443\r\nConnection: close\r\n\r\n".to_owned()
            } else {
                format!(
                    "{method} http://research-feed.test:{}/advisory HTTP/1.1\r\nHost: research-feed.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    up_addr.port()
                )
            };
            let resp = raw_http_request(paddr, req.as_bytes()).await;
            assert!(
                resp.starts_with("HTTP/1.1 405 Method Not Allowed"),
                "expected 405 for {method}, got: {resp}"
            );
        }

        // 3. Scratch root (`read_scratch_file` O_NOFOLLOW + symlink escape block).
        let scratch_root = tmp.path().join("scratch");
        fs::create_dir_all(&scratch_root).expect("mkdir scratch");
        let scratch_root = fs::canonicalize(&scratch_root).expect("canonicalize scratch");
        fs::write(scratch_root.join("clean.txt"), b"safe-scratch-notes").expect("write clean");
        let outside_secret = tmp.path().join("host_secret.txt");
        fs::write(&outside_secret, b"TOP_SECRET_HOST_KEY").expect("write outside");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_secret, scratch_root.join("note.txt"))
                .expect("symlink note.txt");
            if Path::new("/proc/self/environ").exists() {
                std::os::unix::fs::symlink(
                    Path::new("/proc/self/environ"),
                    scratch_root.join("proc_env.txt"),
                )
                .expect("symlink proc_env");
            }
        }

        // 4. IsolatedExtensionManager outside Ikshaka core roots.
        let ext_root = tmp.path().join("extensions");
        let core_forbidden = tmp.path().join("ikshaka_core_bin");
        fs::create_dir_all(&ext_root).expect("mkdir ext");
        fs::create_dir_all(&core_forbidden).expect("mkdir core");
        let ext_mgr = Arc::new(
            IsolatedExtensionManager::new(
                ext_root.clone(),
                vec![core_forbidden],
                Arc::clone(&gate),
                Arc::clone(&kill_switch),
                Arc::clone(&sqlite),
            )
            .expect("ext manager"),
        );

        // 5. HostFirewallContainmentActuator + DurableOutbox.
        let fw_outbox =
            Arc::new(DurableOutbox::open(tmp.path().join("fw_outbox.redb")).expect("fw outbox"));
        #[cfg(unix)]
        let (nft_bin, nft_capture_log) = {
            use std::os::unix::fs::PermissionsExt;
            let script = tmp.path().join("test-nft-bin");
            let capture = tmp.path().join("nft_calls.log");
            let body = format!(
                "#!/bin/sh\necho \"$*\" >> \"{}\"\nexit 0\n",
                capture.display()
            );
            fs::write(&script, body).expect("write nft bin");
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod nft");
            (script, Some(capture))
        };
        #[cfg(windows)]
        let (nft_bin, nft_capture_log): (PathBuf, Option<PathBuf>) =
            (tmp.path().join("missing-nft.exe"), None);

        let fw_actuator = Arc::new(
            HostFirewallContainmentActuator::new(HostFirewallConfig {
                nft_binary: nft_bin,
                ..HostFirewallConfig::default()
            })
            .expect("fw actuator")
            .with_approval_gate(Arc::clone(&gate))
            .with_kill_switch(Arc::clone(&kill_switch))
            .with_protected_assets(protected.clone())
            .with_outbox(Arc::clone(&fw_outbox)),
        );

        // 6. Stage2InvestigatorPool bounded Semaphore(2) prioritization & KillSwitch outbox abort.
        let pool_outbox = Arc::new(
            DurableOutbox::open(tmp.path().join("pool_outbox.redb")).expect("pool outbox"),
        );
        let pool =
            Stage2InvestigatorPool::new(2, Arc::clone(&pool_outbox), Arc::clone(&kill_switch))
                .expect("pool");
        assert_eq!(pool.max_concurrent_sessions(), 2);
        let make_verdict = |conf: f64, label: &str| TriageVerdict {
            verdict_id: Uuid::now_v7(),
            event_ids: Vec::new(),
            snapshot_id: None,
            outcome: TriageOutcome::EscalateStage2,
            confidence: conf,
            model_id: "kev-4b".to_owned(),
            calibrated: true,
            prompt_sha256: "abc".to_owned(),
            rule_ids: Vec::new(),
            rationale: label.to_owned(),
            created_at: Utc::now(),
        };
        let _low_entry = pool
            .enqueue_escalation(
                make_verdict(0.40, "esc-low"),
                ikshaka_investigate::EscalationPriority::new(Severity::Low, 0.40, 1, Utc::now()),
            )
            .expect("enqueue low");
        let high_entry = pool
            .enqueue_escalation(
                make_verdict(0.98, "esc-crit"),
                ikshaka_investigate::EscalationPriority::new(
                    Severity::Critical,
                    0.98,
                    4,
                    Utc::now(),
                ),
            )
            .expect("enqueue crit");
        let p1 = pool.try_claim_next().expect("claim next").expect("claimed");
        assert_eq!(p1.outbox_id(), high_entry.id);
        let p2 = pool.try_claim_next().expect("claim 2nd").expect("claimed2");
        assert!(pool.try_claim_next().expect("saturated").is_none());
        p1.ack().expect("ack 1");
        p2.ack().expect("ack 2");

        // 7. Wire up IkshakaMcpServer + connect real rmcp 3.12.1 Client!
        let cred =
            ScopedSessionCredential::issue("sess-mcp-wire", AgentTransportMode::LocalSandbox, 300)
                .expect("issue mcp cred");
        let token = cred.token_secret().to_owned();
        let server = IkshakaMcpServer::builder(
            cred,
            Arc::clone(&kill_switch),
            Arc::clone(&gate),
            Arc::clone(&sqlite),
            Arc::clone(&egress_proxy),
        )
        .with_graph(graph)
        .with_chatboard(chatboard.clone())
        .with_co_scorer(co_scorer)
        .with_extension_manager(ext_mgr.clone())
        .with_sandbox_scratch_root(scratch_root)
        .with_actuator(fw_actuator.clone())
        .build()
        .expect("build mcp server");

        let (client_io, server_io) = tokio::io::duplex(128 * 1024);
        let server_task = tokio::spawn({
            let srv = server.clone();
            async move {
                let running = srv.serve(server_io).await.expect("serve mcp");
                let _ = running.waiting().await;
            }
        });
        let client = ().serve(client_io).await.expect("connect rmcp client");
        let listed = client
            .list_tools(Default::default())
            .await
            .expect("list_tools");
        assert_eq!(listed.tools.len(), 9);

        // Wrong token rejected cleanly.
        assert!(
            client
                .call_tool(call_params(
                    "list_incidents",
                    json!({"session_token": "wrong-secret"}),
                ))
                .await
                .is_err()
        );

        // `score_with_stage1` calls real loopback /v1/systemone and persists Stage 1 post to SqliteChatboardHub!
        let co_res = client
            .call_tool(call_params(
                "score_with_stage1",
                json!({
                    "session_token": token,
                    "max_items": 1,
                    "items": [{
                        "item_id": "cand-wire-1",
                        "summary": "Suspicious DNS tunnel 198.51.100.77",
                        "entities": [],
                        "question": "Is this malicious C2?"
                    }]
                }),
            ))
            .await
            .expect("score_with_stage1 wire call");
        assert_eq!(co_res.is_error, Some(false));
        assert_eq!(sys1_state.calls.load(Ordering::SeqCst), 1);

        let stage1_posts = chatboard
            .search("cand-wire-1", 10)
            .await
            .expect("search stage1 post");
        assert!(
            stage1_posts
                .iter()
                .any(|p| p.provenance == PostProvenance::Stage1),
            "CoScorer must persist PostProvenance::Stage1 to SqliteChatboardHub"
        );

        // `propose_ioc_watchlist` asymmetric governance: AddTightening succeeds autonomously,
        // SuppressOrWhitelist denied without human ticket and succeeds WITH exact human ticket!
        let tighten = client
            .call_tool(call_params(
                "propose_ioc_watchlist",
                json!({
                    "session_token": token,
                    "action": "add_tightening",
                    "indicator_kind": "ip",
                    "indicator_value": "203.0.113.88",
                    "ttl_secs": 900,
                    "reason": "observed Stage 2 C2 beacon"
                }),
            ))
            .await
            .expect("tightening");
        assert_eq!(tighten.is_error, Some(false));

        let suppress_denied = client
            .call_tool(call_params(
                "propose_ioc_watchlist",
                json!({
                    "session_token": token,
                    "action": "suppress_or_whitelist",
                    "indicator_kind": "ip",
                    "indicator_value": "198.51.100.77",
                    "ttl_secs": 300,
                    "reason": "agent claims benign"
                }),
            ))
            .await
            .expect("suppress returns structured error");
        assert_eq!(suppress_denied.is_error, Some(true));

        let now = Utc::now();
        let sup_proposal = IocWatchlistProposal {
            proposal_id: Uuid::now_v7(),
            proposed_by: PostProvenance::Stage2,
            action: WatchlistAction::SuppressOrWhitelist,
            indicator_kind: ikshaka_core::EntityKind::Ip,
            indicator_value: "198.51.100.77".to_owned(),
            ttl_secs: 300,
            reason: "human reviewed false positive".to_owned(),
            approval_ticket_id: None,
        };
        let sup_req = ApprovalRequest::new(
            "watchlist.suppress",
            sup_proposal.canonical_approval_arguments(),
            "198.51.100.77",
            "sess-mcp-wire",
            BlastRadiusTier::HighImpact,
            "Revert watchlist entry via Stage 3 human operator",
            SecurityProfile::Strict,
            now,
            now + TimeDelta::minutes(5),
        )
        .expect("sup req");
        let sup_ticket = gate
            .issue_human_ticket(
                &sup_req,
                ApprovalScope::AllowOnce,
                now + TimeDelta::minutes(5),
                "operator-alice",
            )
            .expect("issue sup ticket");
        let suppress_ok = client
            .call_tool(call_params(
                "propose_ioc_watchlist",
                json!({
                    "session_token": token,
                    "action": "suppress_or_whitelist",
                    "indicator_kind": "ip",
                    "indicator_value": "198.51.100.77",
                    "ttl_secs": 300,
                    "reason": "human reviewed false positive",
                    "approval_ticket": serde_json::to_value(&sup_ticket).unwrap(),
                }),
            ))
            .await
            .expect("human-signed suppress succeeds");
        assert_eq!(suppress_ok.is_error, Some(false));

        // `read_scratch_file`: regular read works; traversal & symlink escape blocked!
        let clean_read = client
            .call_tool(call_params(
                "read_scratch_file",
                json!({"session_token": token, "relative_path": "clean.txt"}),
            ))
            .await
            .expect("clean scratch read");
        assert_eq!(clean_read.is_error, Some(false));
        assert_eq!(
            clean_read.structured_content.unwrap()["utf8_text"],
            "safe-scratch-notes"
        );

        let traversal = client
            .call_tool(call_params(
                "read_scratch_file",
                json!({"session_token": token, "relative_path": "../host_secret.txt"}),
            ))
            .await
            .expect("traversal blocked");
        assert_eq!(traversal.is_error, Some(true));

        #[cfg(unix)]
        {
            let sym_read = client
                .call_tool(call_params(
                    "read_scratch_file",
                    json!({"session_token": token, "relative_path": "note.txt"}),
                ))
                .await
                .expect("symlink note.txt blocked");
            assert_eq!(sym_read.is_error, Some(true));
            if Path::new("/proc/self/environ").exists() {
                let proc_sym = client
                    .call_tool(call_params(
                        "read_scratch_file",
                        json!({"session_token": token, "relative_path": "proc_env.txt"}),
                    ))
                    .await
                    .expect("symlink proc_env blocked");
                assert_eq!(proc_sym.is_error, Some(true));
            }
        }

        // `web_fetch_get`: allows pinned research host & blocks SSRF/IMDS/registries/redirect/DNS-rebind!
        let valid_fetch = client
            .call_tool(call_params(
                "web_fetch_get",
                json!({
                    "session_token": token,
                    "url": format!("http://research-feed.test:{}/advisory", up_addr.port())
                }),
            ))
            .await
            .expect("valid fetch");
        assert_eq!(valid_fetch.is_error, Some(false));

        for blocked_url in [
            "https://pypi.org/simple/requests/".to_owned(),
            "https://raw.githubusercontent.com/a/b/main/c.py".to_owned(),
            "https://169.254.169.254/latest/meta-data/".to_owned(),
            "http://[::ffff:169.254.169.254]/latest/meta-data/".to_owned(),
            format!("http://research-feed.test:{}/redir-imds", up_addr.port()),
            "http://rebind-imds.test/secret".to_owned(),
            format!("http://research-feed.test:{}/oversized", up_addr.port()),
        ] {
            let res = client
                .call_tool(call_params(
                    "web_fetch_get",
                    json!({"session_token": token, "url": blocked_url}),
                ))
                .await
                .expect("egress blocked call");
            assert_eq!(
                res.is_error,
                Some(true),
                "URL must be blocked: {blocked_url}"
            );
        }

        // `request_extension_install` + `rollback` via concrete `IsolatedExtensionManager`!
        let payload = "echo 'hello safe skill'\n";
        let quar = client
            .call_tool(call_params(
                "request_extension_install",
                json!({
                    "session_token": token,
                    "action": "quarantine",
                    "extension_id": "skill-ioc-enricher",
                    "name": "IoC Enricher",
                    "version": "1.0.0",
                    "kind": "skill",
                    "source_url": "https://extensions.ikshaka.invalid/enricher.tar",
                    "payload_utf8": payload,
                }),
            ))
            .await
            .expect("quarantine and inspect");
        assert_eq!(quar.is_error, Some(false));

        // Install without human ticket must fail.
        let inst_no_ticket = client
            .call_tool(call_params(
                "request_extension_install",
                json!({
                    "session_token": token,
                    "action": "install_pinned",
                    "extension_id": "skill-ioc-enricher",
                }),
            ))
            .await
            .expect("install without ticket rejected");
        assert_eq!(inst_no_ticket.is_error, Some(true));

        // Issue human ticket matching `IsolatedExtensionManager::install_pinned` contract.
        let ext_req = ext_mgr
            .build_install_approval_request("skill-ioc-enricher", "sess-mcp-wire")
            .expect("build install approval req");
        let ext_ticket = gate
            .issue_human_ticket(
                &ext_req,
                ApprovalScope::AllowOnce,
                ext_req.expires_at,
                "operator-alice",
            )
            .expect("ext ticket");
        let inst_ok = client
            .call_tool(call_params(
                "request_extension_install",
                json!({
                    "session_token": token,
                    "action": "install_pinned",
                    "extension_id": "skill-ioc-enricher",
                    "approval_ticket": serde_json::to_value(&ext_ticket).unwrap(),
                }),
            ))
            .await
            .expect("install pinned with ticket");
        assert_eq!(inst_ok.is_error, Some(false));
        assert!(
            ext_root
                .join("installed")
                .join("skill-ioc-enricher")
                .exists()
        );

        // Ticketless MCP extension rollback must fail closed; valid human AllowOnce ticket succeeds & blocks replay.
        let ext_rb_denied = client
            .call_tool(call_params(
                "request_extension_install",
                json!({
                    "session_token": token,
                    "action": "rollback",
                    "extension_id": "skill-ioc-enricher",
                }),
            ))
            .await
            .expect("ticketless ext rollback denied");
        assert_eq!(ext_rb_denied.is_error, Some(true));
        assert!(
            ext_root
                .join("installed")
                .join("skill-ioc-enricher")
                .exists()
        );

        let ext_rb_now = Utc::now();
        let ext_rb_req = ApprovalRequest::new(
            OPERATION_EXTENSION_ROLLBACK,
            canonical_extension_rollback_args("skill-ioc-enricher"),
            "skill-ioc-enricher",
            "sess-mcp-wire",
            BlastRadiusTier::HighImpact,
            "rollback extension skill-ioc-enricher",
            SecurityProfile::Strict,
            ext_rb_now,
            ext_rb_now + TimeDelta::minutes(5),
        )
        .expect("ext rb req");
        let ext_rb_ticket = gate
            .issue_human_ticket(
                &ext_rb_req,
                ApprovalScope::AllowOnce,
                ext_rb_now + TimeDelta::minutes(5),
                "operator-alice",
            )
            .expect("ext rb ticket");
        let ext_rb_ok = client
            .call_tool(call_params(
                "request_extension_install",
                json!({
                    "session_token": token,
                    "action": "rollback",
                    "extension_id": "skill-ioc-enricher",
                    "approval_ticket": serde_json::to_value(&ext_rb_ticket).unwrap(),
                }),
            ))
            .await
            .expect("ticketed MCP ext rollback succeeds");
        assert_eq!(ext_rb_ok.is_error, Some(false));
        let rb: ikshaka_core::ExtensionManifest =
            serde_json::from_value(ext_rb_ok.structured_content.expect("rb manifest"))
                .expect("parse rolled back manifest");
        assert!(matches!(
            rb.state,
            ikshaka_core::ExtensionState::RolledBack | ikshaka_core::ExtensionState::Purged
        ));
        let ext_rb_replay = client
            .call_tool(call_params(
                "request_extension_install",
                json!({
                    "session_token": token,
                    "action": "rollback",
                    "extension_id": "skill-ioc-enricher",
                    "approval_ticket": serde_json::to_value(&ext_rb_ticket).unwrap(),
                }),
            ))
            .await
            .expect("replay ext rollback rejected");
        assert_eq!(ext_rb_replay.is_error, Some(true));

        // `request_containment` via `HostFirewallContainmentActuator`!
        let intent = ContainmentIntent {
            intent_id: Uuid::now_v7(),
            operation_kind: "containment.block_ip".to_owned(),
            actuator_kind: ActuatorKind::HostFirewall,
            target: "203.0.113.99".to_owned(),
            ttl_secs: Some(600),
            rollback_token: "rb-wire-1".to_owned(),
            parameters: BTreeMap::new(),
            ticket_id: None,
        };
        let fw_now = Utc::now();
        let fw_req = ApprovalRequest::new(
            "containment.block_ip",
            HostFirewallContainmentActuator::canonical_arguments_for_intent(&intent),
            "203.0.113.99",
            "sess-mcp-wire",
            BlastRadiusTier::LowReversible,
            "rb-wire-1",
            SecurityProfile::Strict,
            fw_now,
            fw_now + TimeDelta::minutes(5),
        )
        .expect("fw req");
        let fw_ticket = gate
            .issue_human_ticket(
                &fw_req,
                ApprovalScope::AllowOnce,
                fw_now + TimeDelta::minutes(5),
                "operator-alice",
            )
            .expect("fw ticket");

        let contain_res = client
            .call_tool(call_params(
                "request_containment",
                json!({
                    "session_token": token,
                    "operation_kind": "containment.block_ip",
                    "actuator_kind": "host_firewall",
                    "target": "203.0.113.99",
                    "ttl_secs": 600,
                    "rollback_token": "rb-wire-1",
                    "blast_radius": "low_reversible",
                    "approval_ticket": serde_json::to_value(&fw_ticket).unwrap(),
                }),
            ))
            .await
            .expect("request_containment call");
        #[cfg(unix)]
        {
            assert_eq!(
                contain_res.is_error,
                Some(false),
                "containment error: {:?}",
                contain_res.content
            );
            let receipt_val = contain_res.structured_content.expect("receipt");
            let receipt: ikshaka_core::ContainmentReceipt =
                serde_json::from_value(receipt_val).expect("parse receipt");

            // Forged rollback receipt and ticketless rollback must BOTH fail closed without invoking nft delete.
            let forged_receipt = ikshaka_core::ContainmentReceipt {
                intent_id: Uuid::now_v7(),
                actuator_kind: ActuatorKind::HostFirewall,
                target: "198.51.100.77".to_owned(),
                outcome: ikshaka_core::ContainmentOutcome::Applied,
                rollback_token: "rb-forged-wire".to_owned(),
                executed_at: Utc::now(),
                detail: "forged".to_owned(),
            };
            let forged_rb = client
                .call_tool(call_params(
                    "request_containment",
                    json!({
                        "session_token": token,
                        "operation_kind": "containment.rollback",
                        "actuator_kind": "host_firewall",
                        "target": "198.51.100.77",
                        "rollback_token": "rb-forged-wire",
                        "rollback_receipt": serde_json::to_value(&forged_receipt).unwrap(),
                    }),
                ))
                .await
                .expect("forged rollback rejected");
            assert_eq!(forged_rb.is_error, Some(true));

            let no_ticket_rb = client
                .call_tool(call_params(
                    "request_containment",
                    json!({
                        "session_token": token,
                        "operation_kind": "containment.rollback",
                        "actuator_kind": "host_firewall",
                        "target": "203.0.113.99",
                        "rollback_token": "rb-wire-1",
                        "rollback_receipt": serde_json::to_value(&receipt).unwrap(),
                    }),
                ))
                .await
                .expect("ticketless rollback rejected");
            assert_eq!(no_ticket_rb.is_error, Some(true));

            let rb_now = Utc::now();
            let rb_req = ApprovalRequest::new(
                OPERATION_CONTAINMENT_ROLLBACK,
                canonical_containment_rollback_args(&receipt),
                &receipt.target,
                "sess-mcp-wire",
                BlastRadiusTier::HighImpact,
                &receipt.rollback_token,
                SecurityProfile::Strict,
                rb_now,
                rb_now + TimeDelta::minutes(5),
            )
            .expect("rb req");
            let rb_ticket = gate
                .issue_human_ticket(
                    &rb_req,
                    ApprovalScope::AllowOnce,
                    rb_now + TimeDelta::minutes(5),
                    "operator-alice",
                )
                .expect("rb ticket");
            let ok_rb = client
                .call_tool(call_params(
                    "request_containment",
                    json!({
                        "session_token": token,
                        "operation_kind": "containment.rollback",
                        "actuator_kind": "host_firewall",
                        "target": "203.0.113.99",
                        "rollback_token": "rb-wire-1",
                        "rollback_receipt": serde_json::to_value(&receipt).unwrap(),
                        "approval_ticket": serde_json::to_value(&rb_ticket).unwrap(),
                    }),
                ))
                .await
                .expect("ticketed MCP rollback succeeds");
            assert_eq!(ok_rb.is_error, Some(false));

            let capture = fs::read_to_string(nft_capture_log.expect("log path")).expect("read log");
            assert!(
                capture
                    .contains("add element inet ikshaka blocked_ips { 203.0.113.99 timeout 600s }")
            );
            assert!(capture.contains("delete element inet ikshaka blocked_ips { 203.0.113.99 }"));
            assert!(!capture.contains("198.51.100.77"));

            // Replaying the same AllowOnce containment or rollback tickets must fail closed!
            let replay = client
                .call_tool(call_params(
                    "request_containment",
                    json!({
                        "session_token": token,
                        "operation_kind": "containment.block_ip",
                        "actuator_kind": "host_firewall",
                        "target": "203.0.113.99",
                        "ttl_secs": 600,
                        "rollback_token": "rb-wire-1",
                        "blast_radius": "low_reversible",
                        "approval_ticket": serde_json::to_value(&fw_ticket).unwrap(),
                    }),
                ))
                .await
                .expect("replay returns structured error");
            assert_eq!(replay.is_error, Some(true));

            let replay_rb = client
                .call_tool(call_params(
                    "request_containment",
                    json!({
                        "session_token": token,
                        "operation_kind": "containment.rollback",
                        "actuator_kind": "host_firewall",
                        "target": "203.0.113.99",
                        "rollback_token": "rb-wire-1",
                        "rollback_receipt": serde_json::to_value(&receipt).unwrap(),
                        "approval_ticket": serde_json::to_value(&rb_ticket).unwrap(),
                    }),
                ))
                .await
                .expect("replay rollback returns structured error");
            assert_eq!(replay_rb.is_error, Some(true));
        }
        #[cfg(windows)]
        {
            // Missing nft binary fails healthcheck/apply cleanly via BackendUnavailable without panicking.
            assert_eq!(contain_res.is_error, Some(true));
        }

        // Permanent containment override (ttl_secs=null + blast_radius="low_reversible") must be
        // denied even under Flexible with calibrated Stage 1 and zero approval_ticket on all OSes.
        gate.set_profile(SecurityProfile::Flexible, "operator-alice")
            .expect("set flexible");
        server
            .state()
            .set_stage1_attestation(RuntimePolicyAttestation {
                stage1_calibrated: true,
                stage1_confidence: Some(0.95),
                system1_degraded: false,
                tenant_scope: "canary".to_owned(),
            });
        let flex_bypass = client
            .call_tool(call_params(
                "request_containment",
                json!({
                    "session_token": token,
                    "operation_kind": "containment.block_ip",
                    "actuator_kind": "host_firewall",
                    "target": "203.0.113.250",
                    "ttl_secs": null,
                    "rollback_token": "rb-perm-flex",
                    "blast_radius": "low_reversible",
                }),
            ))
            .await
            .expect("flexible permanent override denied");
        assert_eq!(flex_bypass.is_error, Some(true));

        // Finally verify KillSwitch aborts queued pool escalations & blocks subsequent MCP calls.
        let _queued_to_abort = pool
            .enqueue_escalation(
                make_verdict(0.70, "esc-abort"),
                ikshaka_investigate::EscalationPriority::new(Severity::Medium, 0.70, 1, Utc::now()),
            )
            .expect("enqueue esc-abort");
        kill_switch.trigger(
            KillTriggerSource::TuiButton,
            Some("operator-alice".to_owned()),
            "end of E2E verify kill switch".to_owned(),
        );
        let abort_report = pool.abort_pending_by_kill_switch().expect("abort pool");
        assert!(!abort_report.aborted_pending.is_empty());
        assert!(
            client
                .call_tool(call_params(
                    "list_incidents",
                    json!({"session_token": token})
                ))
                .await
                .is_err()
        );

        drop(client);
        let _ = server_task.await;
        proxy_handle.shutdown().await;
        up_srv.abort();
        sys1_srv.abort();
        sqlite.verify_chain().expect("full E2E audit chain valid");
    })
}

fn tests() -> Vec<TestCase> {
    vec![
        TestCase {
            name: "investigate_config_session_bounds_and_transport_honesty",
            run: investigate_config_session_bounds_and_transport_honesty,
        },
        TestCase {
            name: "investigate_error_conversions_preserve_kill_switch_and_policy_semantics",
            run: investigate_error_conversions_preserve_kill_switch_and_policy_semantics,
        },
        TestCase {
            name: "stg2_01_local_sandbox_acp_permission_governance_and_kill_switch",
            run: stg2_01_local_sandbox_acp_permission_governance_and_kill_switch,
        },
        TestCase {
            name: "sec02_remote_mtls_acp_and_sandbox_attestation",
            run: sec02_remote_mtls_acp_and_sandbox_attestation,
        },
        TestCase {
            name: "stg2_01_mcp_wire_systemone_chatboard_sandbox_proxy_extensions_firewall_pool",
            run: stg2_01_mcp_wire_systemone_chatboard_sandbox_proxy_extensions_firewall_pool,
        },
    ]
}

fn should_run(name: &str, filters: &[String], skip: &HashSet<String>, exact: bool) -> bool {
    if skip.contains(name) {
        return false;
    }
    if filters.is_empty() {
        return true;
    }
    if exact {
        filters.iter().any(|f| f == name)
    } else {
        filters.iter().any(|f| name.contains(f))
    }
}

fn main() {
    if let Some(mode) = detect_acp_stdio_child_mode() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("ACP child tokio runtime");
        rt.block_on(run_acp_stdio_child_agent(&mode));
        return;
    }

    let mut list_only = false;
    let mut exact = false;
    let mut ignored_only = false;
    let mut include_ignored = false;
    let mut filters = Vec::new();
    let mut skip = HashSet::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--list" => list_only = true,
            "--exact" => exact = true,
            "--ignored" => ignored_only = true,
            "--include-ignored" => include_ignored = true,
            "--nocapture" | "--show-output" => {}
            "--format" | "--color" | "-Z" => {
                let _ = args.next();
            }
            "--skip" => {
                if let Some(val) = args.next() {
                    skip.insert(val);
                }
            }
            s if s.starts_with("--skip=") => {
                if let Some(val) = s.strip_prefix("--skip=") {
                    skip.insert(val.to_owned());
                }
            }
            s if s.starts_with("--") => {}
            other => filters.push(other.to_owned()),
        }
    }

    let selected: Vec<TestCase> = if ignored_only {
        Vec::new()
    } else {
        let _ = include_ignored;
        tests()
            .into_iter()
            .filter(|t| should_run(t.name, &filters, &skip, exact))
            .collect()
    };

    if list_only {
        for test in &selected {
            println!("{}: test", test.name);
        }
        return;
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("integration test runtime");

    println!("running {} tests", selected.len());
    for test in selected {
        print!("test {} ... ", test.name);
        rt.block_on((test.run)());
        println!("ok");
    }
}
