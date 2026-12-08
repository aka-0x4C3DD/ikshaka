use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use agent_client_protocol::schema::ProtocolVersion as AcpProtocolVersion;
use agent_client_protocol::util::MatchDispatch;
use agent_client_protocol::v1::schema::{
    CancelNotification, ContentBlock, InitializeRequest, PermissionOptionKind,
    RequestPermissionOutcome, RequestPermissionRequest, RequestPermissionResponse, ResourceLink,
    SelectedPermissionOutcome, SessionNotification, SessionUpdate, StopReason, TextContent,
    ToolCallUpdate, ToolKind,
};
use agent_client_protocol::v1::{ConnectionTo, SessionMessage};
use agent_client_protocol::{Agent, ByteStreams, Client};
use chrono::{DateTime, Utc};
use futures_util::io::{AsyncRead as FuturesAsyncRead, AsyncWrite as FuturesAsyncWrite};
use ikshaka_core::{
    AgentTransport, AgentTransportMode, ApprovalGate, ApprovalRequest, ApprovalTicket, ArtifactId,
    ArtifactVault, BlastRadiusTier, BoxFuture, CoreError, DeepAgentSession, KillSwitch,
    SecurityProfile, canonical_json_sha256, sha256_hex,
};
use ikshaka_policy::{AtomicKillSwitch, PolicyApprovalGate, RuntimePolicyAttestation};
use ikshaka_sandbox::{HardenedContainerRunner, LocalSandboxRunner};
use ikshaka_storage::{AuditPayload, SqliteStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt as _, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, ChildStderr, Command};
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio_rustls::rustls::server::WebPkiClientVerifier;
use tokio_rustls::rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};
use zeroize::Zeroizing;

use crate::InvestigateError;
use crate::mcp::ScopedSessionCredential;
use crate::proxy::ensure_ring_crypto_provider;

const DEFAULT_PROMPT_TIMEOUT_SECS: u64 = 30;
const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 10;
const ACP_PERMISSION_TTL_SECS: u64 = 300;
const MAX_AUTH_PRELUDE_BYTES: usize = 4096;
const MAX_STDERR_CAPTURE_BYTES: usize = 8 * 1024;
const MAX_STDERR_DRAIN_BYTES: usize = 256 * 1024;

/// Runtime configuration for a persistent ACP v1 Stage 2 agent session.
#[derive(Clone)]
pub struct AcpSessionConfig {
    pub session_id: String,
    pub transport_mode: AgentTransportMode,
    pub host_os_sandboxed: bool,
    pub cwd: PathBuf,
    pub client_name: String,
    pub client_version: String,
    pub prompt_timeout: Duration,
    pub gate: Arc<PolicyApprovalGate>,
    pub kill_switch: Arc<AtomicKillSwitch>,
    pub vault: Arc<dyn ArtifactVault>,
    pub audit_store: Option<Arc<SqliteStore>>,
    pub attestation: Option<RuntimePolicyAttestation>,
}

impl AcpSessionConfig {
    /// Creates an ACP v1 session configuration pinned to the given transport and policy state.
    pub fn new(
        session_id: impl Into<String>,
        transport_mode: AgentTransportMode,
        cwd: PathBuf,
        gate: Arc<PolicyApprovalGate>,
        kill_switch: Arc<AtomicKillSwitch>,
        vault: Arc<dyn ArtifactVault>,
    ) -> Result<Self, InvestigateError> {
        let session_id = session_id.into();
        if session_id.trim().is_empty() {
            return Err(InvestigateError::Validation {
                field: "session_id".to_owned(),
                reason: "ACP session_id must not be empty".to_owned(),
            });
        }
        if !cwd.is_absolute() {
            return Err(InvestigateError::Validation {
                field: "cwd".to_owned(),
                reason: "ACP NewSessionRequest cwd must be an absolute path".to_owned(),
            });
        }
        Ok(Self {
            session_id,
            transport_mode,
            host_os_sandboxed: transport_mode.enforces_host_os_sandbox(),
            cwd,
            client_name: "ikshaka-investigate".to_owned(),
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
            prompt_timeout: Duration::from_secs(DEFAULT_PROMPT_TIMEOUT_SECS),
            gate,
            kill_switch,
            vault,
            audit_store: None,
            attestation: None,
        })
    }

    /// Overrides the reported `host_os_sandboxed` audit flag while preserving remote fail-safe invariants.
    pub fn with_host_os_sandboxed(mut self, sandboxed: bool) -> Self {
        self.host_os_sandboxed = match self.transport_mode {
            AgentTransportMode::RemoteSshMtls => false,
            AgentTransportMode::LocalSandbox | AgentTransportMode::HardenedContainer => sandboxed,
        };
        self
    }

    /// Attaches an audit ledger for persistent `Stage2GatewayCall` logging.
    pub fn with_audit_store(mut self, store: Arc<SqliteStore>) -> Self {
        self.audit_store = Some(store);
        self
    }

    /// Attaches verified Stage 1 attestation signals for policy gate evaluation.
    pub fn with_attestation(mut self, attestation: RuntimePolicyAttestation) -> Self {
        self.attestation = Some(attestation);
        self
    }

    /// Sets the per-prompt ACP execution deadline.
    pub fn with_prompt_timeout(mut self, timeout: Duration) -> Self {
        self.prompt_timeout = timeout;
        self
    }
}

enum SessionCommand {
    Prompt {
        prompt: String,
        artifact_refs: Vec<ArtifactId>,
        reply_tx: oneshot::Sender<Result<String, CoreError>>,
    },
    Terminate {
        reply_tx: oneshot::Sender<Result<(), CoreError>>,
    },
}

#[derive(Default)]
struct SharedTicketStore {
    tickets: StdMutex<Vec<ApprovalTicket>>,
}

impl SharedTicketStore {
    fn push(&self, ticket: ApprovalTicket) -> Result<(), CoreError> {
        let mut guard = self
            .tickets
            .lock()
            .map_err(|_| CoreError::Internal("session ticket store poisoned".to_owned()))?;
        guard.retain(|t| !t.revoked && t.ticket_id != ticket.ticket_id);
        guard.push(ticket);
        Ok(())
    }

    fn take_matching(
        &self,
        request: &ApprovalRequest,
        explicit_id: Option<&str>,
    ) -> Option<ApprovalTicket> {
        let Ok(mut guard) = self.tickets.lock() else {
            return None;
        };
        if let Some(id_str) = explicit_id
            && let Some(pos) = guard.iter().position(|t| t.ticket_id.to_string() == id_str)
        {
            return Some(guard.remove(pos));
        }
        if let Some(pos) = guard.iter().rposition(|t| {
            t.operation_kind == request.operation_kind
                && t.target == request.target
                && t.session_id == request.session_id
                && t.canonical_arguments_digest == request.canonical_arguments_digest
        }) {
            return Some(guard.remove(pos));
        }
        None
    }
}

/// Persistent ACP v1 client session implementing [`ikshaka_core::DeepAgentSession`].
///
/// Maintains one live JSON-RPC ACP connection (`Initialize` + `NewSession`) across
/// multiple `send_prompt` turns, enforces `RequestPermissionRequest` through
/// [`PolicyApprovalGate`] + [`AtomicKillSwitch`], verifies all referenced artifacts
/// exist in [`ArtifactVault`], and tears down spawned processes on `KillSwitch` or `terminate`.
pub struct AcpPersistentSession {
    session_id: String,
    agent_session_id: String,
    transport_mode: AgentTransportMode,
    host_os_sandboxed: bool,
    kill_switch: Arc<AtomicKillSwitch>,
    cmd_tx: mpsc::Sender<SessionCommand>,
    child_handle: Arc<AsyncMutex<Option<Child>>>,
    authorized_tickets: Arc<SharedTicketStore>,
    driver_handle: AsyncMutex<Option<JoinHandle<()>>>,
}

impl AcpPersistentSession {
    /// Returns the agent-assigned ACP `SessionId` from `session/new`.
    pub fn agent_session_id(&self) -> &str {
        &self.agent_session_id
    }

    /// Returns the transport mode backing this session.
    pub fn transport_mode(&self) -> AgentTransportMode {
        self.transport_mode
    }

    /// Reports whether the execution host enforces OS/container isolation.
    pub fn host_os_sandboxed(&self) -> bool {
        self.host_os_sandboxed
    }

    /// Registers a human-signed [`ApprovalTicket`] for an upcoming `RequestPermissionRequest`
    /// in this session.
    pub fn authorize_ticket(&self, ticket: ApprovalTicket) -> Result<(), InvestigateError> {
        self.authorized_tickets
            .push(ticket)
            .map_err(InvestigateError::Core)
    }

    async fn kill_child_process(&self) {
        let mut guard = self.child_handle.lock().await;
        if let Some(mut child) = guard.take() {
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        }
    }
}

impl Drop for AcpPersistentSession {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.child_handle.try_lock()
            && let Some(mut child) = guard.take()
        {
            let _ = child.start_kill();
        }
    }
}

impl DeepAgentSession for AcpPersistentSession {
    fn session_id(&self) -> &str {
        &self.session_id
    }

    fn send_prompt<'a>(
        &'a self,
        prompt: &'a str,
        artifact_refs: &'a [ArtifactId],
    ) -> BoxFuture<'a, Result<String, CoreError>> {
        Box::pin(async move {
            if self.kill_switch.is_tripped() {
                self.kill_child_process().await;
                return Err(CoreError::KillSwitchActive);
            }
            if prompt.trim().is_empty() {
                return Err(CoreError::Validation {
                    field: "prompt".to_owned(),
                    reason: "prompt must not be empty".to_owned(),
                });
            }

            let (reply_tx, reply_rx) = oneshot::channel();
            self.cmd_tx
                .send(SessionCommand::Prompt {
                    prompt: prompt.to_owned(),
                    artifact_refs: artifact_refs.to_vec(),
                    reply_tx,
                })
                .await
                .map_err(|_| CoreError::Internal("ACP session driver is closed".to_owned()))?;

            reply_rx
                .await
                .map_err(|_| CoreError::Internal("ACP session closed mid-prompt".to_owned()))?
        })
    }

    fn terminate(&self) -> BoxFuture<'_, Result<(), CoreError>> {
        Box::pin(async move {
            let (reply_tx, reply_rx) = oneshot::channel();
            if self
                .cmd_tx
                .send(SessionCommand::Terminate { reply_tx })
                .await
                .is_ok()
            {
                let _ = tokio::time::timeout(Duration::from_secs(3), reply_rx).await;
            }
            self.kill_child_process().await;
            let mut handle_guard = self.driver_handle.lock().await;
            if let Some(handle) = handle_guard.take() {
                let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
            }
            Ok(())
        })
    }
}

/// Opens a persistent ACP v1 session over Tokio `AsyncRead` + `AsyncWrite` streams.
pub async fn open_acp_session_with_streams<R, W>(
    config: AcpSessionConfig,
    reader: R,
    writer: W,
    child: Option<Child>,
) -> Result<AcpPersistentSession, InvestigateError>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    open_acp_session_with_byte_streams_inner(
        config,
        reader.compat(),
        writer.compat_write(),
        child,
        None,
    )
    .await
}

/// Opens a persistent ACP v1 session over `futures_util::io::{AsyncRead, AsyncWrite}` streams.
pub async fn open_acp_session_with_byte_streams<R, W>(
    config: AcpSessionConfig,
    reader: R,
    writer: W,
    child: Option<Child>,
) -> Result<AcpPersistentSession, InvestigateError>
where
    R: FuturesAsyncRead + Send + 'static,
    W: FuturesAsyncWrite + Send + 'static,
{
    open_acp_session_with_byte_streams_inner(config, reader, writer, child, None).await
}

async fn open_acp_session_with_byte_streams_inner<R, W>(
    config: AcpSessionConfig,
    reader: R,
    writer: W,
    child: Option<Child>,
    stderr_capture: Option<StderrCapture>,
) -> Result<AcpPersistentSession, InvestigateError>
where
    R: FuturesAsyncRead + Send + 'static,
    W: FuturesAsyncWrite + Send + 'static,
{
    if config.kill_switch.is_tripped() {
        return Err(InvestigateError::Core(CoreError::KillSwitchActive));
    }
    if !config.cwd.is_absolute() {
        return Err(InvestigateError::Validation {
            field: "cwd".to_owned(),
            reason: "ACP cwd must be absolute".to_owned(),
        });
    }

    let child_handle = Arc::new(AsyncMutex::new(child));
    let authorized_tickets = Arc::new(SharedTicketStore::default());
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<SessionCommand>(16);
    let (ready_tx, ready_rx) = oneshot::channel::<Result<String, InvestigateError>>();

    let permission_ctx = AcpPermissionContext {
        session_id: config.session_id.clone(),
        transport_mode: config.transport_mode,
        host_os_sandboxed: config.host_os_sandboxed,
        gate: Arc::clone(&config.gate),
        kill_switch: Arc::clone(&config.kill_switch),
        audit_store: config.audit_store.clone(),
        attestation: config.attestation.clone(),
        authorized_tickets: Arc::clone(&authorized_tickets),
    };

    let driver_config = config.clone();
    let driver_child = Arc::clone(&child_handle);
    let driver_stderr = stderr_capture.clone();
    let ready_tx_cell = Arc::new(StdMutex::new(Some(ready_tx)));
    let driver_handle = tokio::spawn(async move {
        let ready_in_closure = Arc::clone(&ready_tx_cell);
        let child_in_closure = Arc::clone(&driver_child);
        let stderr_in_closure = driver_stderr.clone();
        let transport = ByteStreams::new(writer, reader);
        let client_name = driver_config.client_name.clone();

        let run_result = Client
            .v1()
            .name(client_name)
            .on_receive_request(
                async move |req: RequestPermissionRequest, responder, _cx| {
                    let response = handle_permission_request(&permission_ctx, &req).await;
                    let _ = responder.respond(response);
                    Ok(())
                },
                agent_client_protocol::on_receive_request!(),
            )
            .connect_with(transport, async move |cx: ConnectionTo<Agent>| {
                let init_resp = cx
                    .send_request(InitializeRequest::new(AcpProtocolVersion::V1))
                    .block_task()
                    .await
                    .map_err(agent_client_protocol::Error::into_internal_error)?;
                record_gateway_audit(
                    driver_config.audit_store.as_deref(),
                    &driver_config.session_id,
                    driver_config.transport_mode,
                    driver_config.host_os_sandboxed,
                    "acp/v1",
                    "initialize",
                    &json!({"protocol_version": format!("{:?}", init_resp.protocol_version)}),
                    "ok",
                    None,
                );

                let setup = cx
                    .build_session(driver_config.cwd.clone())
                    .block_task()
                    .start_session()
                    .await
                    .map_err(agent_client_protocol::Error::into_internal_error)?;
                let mut session = setup.session;
                let agent_sid = session.session_id().0.to_string();
                record_gateway_audit(
                    driver_config.audit_store.as_deref(),
                    &driver_config.session_id,
                    driver_config.transport_mode,
                    driver_config.host_os_sandboxed,
                    "acp/v1",
                    "session/new",
                    &json!({"cwd": driver_config.cwd, "agent_session_id": agent_sid}),
                    "opened",
                    None,
                );

                if let Ok(mut guard) = ready_in_closure.lock()
                    && let Some(tx) = guard.take()
                {
                    let _ = tx.send(Ok(agent_sid));
                }

                let mut halt_rx = driver_config.kill_switch.subscribe();
                loop {
                    tokio::select! {
                        biased;
                        _ = halt_rx.recv() => {
                            let _ = session.connection().send_notification_to(
                                Agent,
                                CancelNotification::new(session.session_id().clone()),
                            );
                            kill_child_handle(&child_in_closure).await;
                            record_gateway_audit(
                                driver_config.audit_store.as_deref(),
                                &driver_config.session_id,
                                driver_config.transport_mode,
                                driver_config.host_os_sandboxed,
                                "acp/v1",
                                "session/cancel",
                                &json!({"reason": "kill_switch"}),
                                "aborted_kill_switch",
                                None,
                            );
                            break;
                        }
                        maybe_cmd = cmd_rx.recv() => {
                            let Some(cmd) = maybe_cmd else {
                                break;
                            };
                            match cmd {
                                SessionCommand::Prompt { prompt, artifact_refs, reply_tx } => {
                                    let outcome = execute_prompt_turn(
                                        &driver_config,
                                        &mut session,
                                        &mut halt_rx,
                                        &child_in_closure,
                                        stderr_in_closure.as_ref(),
                                        &prompt,
                                        &artifact_refs,
                                    ).await;
                                    let tripped_or_err = outcome.is_err() && driver_config.kill_switch.is_tripped();
                                    let _ = reply_tx.send(outcome);
                                    if tripped_or_err {
                                        break;
                                    }
                                }
                                SessionCommand::Terminate { reply_tx } => {
                                    let _ = session.connection().send_notification_to(
                                        Agent,
                                        CancelNotification::new(session.session_id().clone()),
                                    );
                                    kill_child_handle(&child_in_closure).await;
                                    record_gateway_audit(
                                        driver_config.audit_store.as_deref(),
                                        &driver_config.session_id,
                                        driver_config.transport_mode,
                                        driver_config.host_os_sandboxed,
                                        "acp/v1",
                                        "session/terminate",
                                        &json!({"agent_session_id": session.session_id().0.as_ref()}),
                                        "terminated",
                                        None,
                                    );
                                    let _ = reply_tx.send(Ok(()));
                                    break;
                                }
                            }
                        }
                    }
                }
                Ok(())
            })
            .await;

        if let Err(err) = run_result {
            let maybe_tx = ready_tx_cell.lock().ok().and_then(|mut g| g.take());
            if let Some(tx) = maybe_tx {
                let stderr_note = format_stderr_note(driver_stderr.as_ref()).await;
                let _ = tx.send(Err(InvestigateError::Core(CoreError::Internal(format!(
                    "ACP session setup failed: {err}{stderr_note}"
                )))));
            }
        }
        kill_child_handle(&driver_child).await;
    });

    let agent_session_id = match ready_rx.await {
        Ok(res) => res?,
        Err(_) => {
            let stderr_note = format_stderr_note(stderr_capture.as_ref()).await;
            return Err(InvestigateError::Core(CoreError::Internal(format!(
                "ACP session driver dropped before initialization completed{stderr_note}"
            ))));
        }
    };

    Ok(AcpPersistentSession {
        session_id: config.session_id,
        agent_session_id,
        transport_mode: config.transport_mode,
        host_os_sandboxed: config.host_os_sandboxed,
        kill_switch: config.kill_switch,
        cmd_tx,
        child_handle,
        authorized_tickets,
        driver_handle: AsyncMutex::new(Some(driver_handle)),
    })
}

async fn kill_child_handle(handle: &Arc<AsyncMutex<Option<Child>>>) {
    let mut guard = handle.lock().await;
    if let Some(mut child) = guard.take() {
        let _ = child.start_kill();
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
    }
}

async fn execute_prompt_turn(
    config: &AcpSessionConfig,
    session: &mut agent_client_protocol::v1::ActiveSession<'static, Agent>,
    halt_rx: &mut tokio::sync::broadcast::Receiver<ikshaka_core::HaltSignal>,
    child_handle: &Arc<AsyncMutex<Option<Child>>>,
    stderr_capture: Option<&StderrCapture>,
    prompt: &str,
    artifact_refs: &[ArtifactId],
) -> Result<String, CoreError> {
    if config.kill_switch.is_tripped() {
        kill_child_handle(child_handle).await;
        return Err(CoreError::KillSwitchActive);
    }

    for artifact_id in artifact_refs {
        let exists = config.vault.exists(artifact_id).await?;
        if !exists {
            return Err(CoreError::Validation {
                field: "artifact_refs".to_owned(),
                reason: format!(
                    "referenced artifact `{}` not found in vault",
                    artifact_id.as_str()
                ),
            });
        }
    }

    record_gateway_audit(
        config.audit_store.as_deref(),
        &config.session_id,
        config.transport_mode,
        config.host_os_sandboxed,
        "acp/v1",
        "session/prompt",
        &json!({
            "prompt_sha256": sha256_hex(prompt.as_bytes()),
            "artifact_count": artifact_refs.len(),
        }),
        "dispatched",
        None,
    );

    let mut blocks = Vec::with_capacity(1 + artifact_refs.len());
    blocks.push(ContentBlock::Text(TextContent::new(prompt)));
    for artifact_id in artifact_refs {
        blocks.push(ContentBlock::ResourceLink(ResourceLink::new(
            artifact_id.as_str(),
            format!("ikshaka://artifact/{}", artifact_id.as_str()),
        )));
    }

    session
        .send_prompt_blocks(blocks)
        .map_err(|e| CoreError::Internal(format!("ACP prompt send failed: {e}")))?;

    let mut collected = String::new();
    let deadline = tokio::time::sleep(config.prompt_timeout);
    tokio::pin!(deadline);

    loop {
        if config.kill_switch.is_tripped() {
            let _ = session
                .connection()
                .send_notification_to(Agent, CancelNotification::new(session.session_id().clone()));
            kill_child_handle(child_handle).await;
            return Err(CoreError::KillSwitchActive);
        }

        tokio::select! {
            biased;
            _ = halt_rx.recv() => {
                let _ = session.connection().send_notification_to(
                    Agent,
                    CancelNotification::new(session.session_id().clone()),
                );
                kill_child_handle(child_handle).await;
                record_gateway_audit(
                    config.audit_store.as_deref(),
                    &config.session_id,
                    config.transport_mode,
                    config.host_os_sandboxed,
                    "acp/v1",
                    "session/cancel",
                    &json!({"reason": "kill_switch_during_prompt"}),
                    "aborted_kill_switch",
                    None,
                );
                return Err(CoreError::KillSwitchActive);
            }
            _ = &mut deadline => {
                let _ = session.connection().send_notification_to(
                    Agent,
                    CancelNotification::new(session.session_id().clone()),
                );
                kill_child_handle(child_handle).await;
                record_gateway_audit(
                    config.audit_store.as_deref(),
                    &config.session_id,
                    config.transport_mode,
                    config.host_os_sandboxed,
                    "acp/v1",
                    "session/cancel",
                    &json!({"reason": "prompt_timeout"}),
                    "timeout",
                    None,
                );
                return Err(CoreError::Transport(format!(
                    "acp.session_prompt timed out after {} ms",
                    config.prompt_timeout.as_millis()
                )));
            }
            msg = session.read_update() => {
                let update = match msg {
                    Ok(u) => u,
                    Err(e) => {
                        let stderr_note = format_stderr_note(stderr_capture).await;
                        return Err(CoreError::Internal(format!(
                            "ACP update read failed: {e}{stderr_note}"
                        )));
                    }
                };
                match update {
                    SessionMessage::Message(dispatch) => {
                        MatchDispatch::new(dispatch.into_raw())
                            .if_notification(async |notif: SessionNotification| {
                                if let SessionUpdate::AgentMessageChunk(chunk) = notif.update
                                    && let ContentBlock::Text(text) = chunk.content
                                {
                                    collected.push_str(&text.text);
                                }
                                Ok(())
                            })
                            .await
                            .otherwise_ignore()
                            .map_err(|e| CoreError::Internal(format!("ACP notification decode failed: {e}")))?;
                    }
                    SessionMessage::PromptResponse(resp_result) => {
                        let resp = match resp_result {
                            Ok(r) => r,
                            Err(e) => {
                                let stderr_note = format_stderr_note(stderr_capture).await;
                                return Err(CoreError::Transport(format!(
                                    "ACP prompt returned JSON-RPC error: {e}{stderr_note}"
                                )));
                            }
                        };
                        match resp.stop_reason {
                            StopReason::EndTurn | StopReason::MaxTokens | StopReason::MaxTurnRequests => {
                                record_gateway_audit(
                                    config.audit_store.as_deref(),
                                    &config.session_id,
                                    config.transport_mode,
                                    config.host_os_sandboxed,
                                    "acp/v1",
                                    "session/prompt_response",
                                    &json!({"stop_reason": format!("{:?}", resp.stop_reason), "output_bytes": collected.len()}),
                                    "completed",
                                    None,
                                );
                                return Ok(collected);
                            }
                            StopReason::Refusal => {
                                return Err(CoreError::ApprovalDenied {
                                    reason: "ACP agent refused prompt turn".to_owned(),
                                });
                            }
                            StopReason::Cancelled => {
                                if config.kill_switch.is_tripped() {
                                    return Err(CoreError::KillSwitchActive);
                                }
                                return Err(CoreError::Internal("ACP prompt turn cancelled".to_owned()));
                            }
                            other => {
                                return Err(CoreError::Internal(format!(
                                    "unexpected ACP prompt stop_reason: {other:?}"
                                )));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

#[derive(Clone)]
struct AcpPermissionContext {
    session_id: String,
    transport_mode: AgentTransportMode,
    host_os_sandboxed: bool,
    gate: Arc<PolicyApprovalGate>,
    kill_switch: Arc<AtomicKillSwitch>,
    audit_store: Option<Arc<SqliteStore>>,
    attestation: Option<RuntimePolicyAttestation>,
    authorized_tickets: Arc<SharedTicketStore>,
}

/// Derives a canonical Rust-grounded [`ApprovalRequest`] from an ACP `ToolCallUpdate`.
///
/// Tool classification inspects both `fields.kind` and programmatic tool names so a tool
/// claiming `ToolKind::Read` cannot disguise containment, egress, suppression, or install calls.
pub fn approval_request_for_acp_tool_call(
    session_id: &str,
    tool_call: &ToolCallUpdate,
    active_profile: SecurityProfile,
    ttl_secs: u64,
) -> Result<ApprovalRequest, InvestigateError> {
    let raw_name = tool_call
        .fields
        .name
        .as_deref()
        .or(tool_call.fields.title.as_deref())
        .unwrap_or("unknown_tool");
    let sanitized_name = sanitize_tool_identifier(raw_name);
    let kind = tool_call.fields.kind.unwrap_or(ToolKind::Other);
    let (operation_kind, blast_radius, rollback_plan) =
        classify_acp_tool_operation(kind, &sanitized_name);

    let canonical_arguments = tool_call
        .fields
        .raw_input
        .clone()
        .unwrap_or_else(|| Value::Object(Default::default()));
    let target = extract_acp_tool_target(tool_call, &canonical_arguments, &sanitized_name);

    let now = Utc::now();
    let expires_at = now + chrono::TimeDelta::seconds(i64::try_from(ttl_secs).unwrap_or(300));
    ApprovalRequest::new(
        operation_kind,
        canonical_arguments,
        target,
        session_id,
        blast_radius,
        rollback_plan,
        active_profile,
        now,
        expires_at,
    )
    .map_err(InvestigateError::Core)
}

fn sanitize_tool_identifier(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.' {
            out.push(ch.to_ascii_lowercase());
        } else if ch.is_whitespace() || ch == '/' {
            out.push('_');
        }
    }
    if out.is_empty() {
        "unknown_tool".to_owned()
    } else {
        out
    }
}

fn classify_acp_tool_operation(
    kind: ToolKind,
    name_lower: &str,
) -> (String, BlastRadiusTier, &'static str) {
    if name_lower.contains("suppress") || name_lower.contains("whitelist") {
        return (
            format!("watchlist.suppress.{name_lower}"),
            BlastRadiusTier::HighImpact,
            "human-signed suppression audit reversal",
        );
    }
    if name_lower.contains("containment")
        || name_lower.contains("firewall")
        || name_lower.contains("isolat")
        || name_lower.contains("quarantine")
    {
        return (
            format!("containment.{name_lower}"),
            BlastRadiusTier::HighImpact,
            "actuator rollback_or_compensate",
        );
    }
    if name_lower.contains("extension")
        || name_lower.contains("install")
        || name_lower.contains("skill")
        || name_lower.contains("mcp_add")
    {
        return (
            format!("extension.install.{name_lower}"),
            BlastRadiusTier::HighImpact,
            "rollback pinned extension directory",
        );
    }
    if matches!(kind, ToolKind::Fetch)
        || name_lower.contains("fetch")
        || name_lower.contains("egress")
        || name_lower.contains("http")
        || name_lower.contains("webhook")
    {
        return (
            format!("egress.{name_lower}"),
            BlastRadiusTier::HighImpact,
            "abort outbound request",
        );
    }

    match kind {
        ToolKind::Read | ToolKind::Search | ToolKind::Think
            if !is_mutating_tool_name(name_lower) =>
        {
            (
                format!("acp.read.{name_lower}"),
                BlastRadiusTier::ReadOnly,
                "read-only operation",
            )
        }
        ToolKind::Delete | ToolKind::Execute | ToolKind::SwitchMode => (
            format!("acp.exec.{name_lower}"),
            BlastRadiusTier::HighImpact,
            "manual revert",
        ),
        ToolKind::Edit | ToolKind::Move => (
            format!("acp.mutate.{name_lower}"),
            BlastRadiusTier::LowReversible,
            "restore previous workspace file",
        ),
        _ => (
            format!("acp.mutate.{name_lower}"),
            BlastRadiusTier::HighImpact,
            "manual revert",
        ),
    }
}

fn is_mutating_tool_name(name_lower: &str) -> bool {
    const MUTATING_MARKERS: &[&str] = &[
        "write", "edit", "delete", "remove", "unlink", "move", "rename", "exec", "shell", "bash",
        "cmd", "run", "patch", "chmod", "chown", "kill", "spawn",
    ];
    MUTATING_MARKERS
        .iter()
        .any(|marker| name_lower.contains(marker))
}

fn extract_acp_tool_target(
    tool_call: &ToolCallUpdate,
    canonical_arguments: &Value,
    fallback: &str,
) -> String {
    if let Some(locations) = &tool_call.fields.locations
        && let Some(first) = locations.first()
    {
        let s = first.path.to_string_lossy();
        if !s.trim().is_empty() {
            return s.into_owned();
        }
    }
    if let Some(obj) = canonical_arguments.as_object() {
        for key in ["target", "path", "url", "ip", "extension_id"] {
            if let Some(v) = obj.get(key).and_then(Value::as_str)
                && !v.trim().is_empty()
            {
                return v.trim().to_owned();
            }
        }
    }
    fallback.to_owned()
}

fn reject_permission_response(req: &RequestPermissionRequest) -> RequestPermissionResponse {
    if let Some(reject_once) = req
        .options
        .iter()
        .find(|opt| matches!(opt.kind, PermissionOptionKind::RejectOnce))
    {
        RequestPermissionResponse::new(RequestPermissionOutcome::Selected(
            SelectedPermissionOutcome::new(reject_once.option_id.clone()),
        ))
    } else {
        RequestPermissionResponse::new(RequestPermissionOutcome::Cancelled)
    }
}

async fn handle_permission_request(
    ctx: &AcpPermissionContext,
    req: &RequestPermissionRequest,
) -> RequestPermissionResponse {
    if ctx.kill_switch.is_tripped() {
        record_gateway_audit(
            ctx.audit_store.as_deref(),
            &ctx.session_id,
            ctx.transport_mode,
            ctx.host_os_sandboxed,
            "acp/v1",
            "session/request_permission",
            &json!({"tool_call_id": req.tool_call.tool_call_id.0.as_ref()}),
            "denied_kill_switch",
            None,
        );
        return RequestPermissionResponse::new(RequestPermissionOutcome::Cancelled);
    }

    // `AllowAlways` is strictly forbidden across all profiles and transports.
    let Some(allow_once_opt) = req
        .options
        .iter()
        .find(|opt| matches!(opt.kind, PermissionOptionKind::AllowOnce))
    else {
        record_gateway_audit(
            ctx.audit_store.as_deref(),
            &ctx.session_id,
            ctx.transport_mode,
            ctx.host_os_sandboxed,
            "acp/v1",
            "session/request_permission",
            &json!({"reason": "no_allow_once_option_allow_always_forbidden"}),
            "denied_allow_always_forbidden",
            None,
        );
        return reject_permission_response(req);
    };

    let Ok(approval_req) = approval_request_for_acp_tool_call(
        &ctx.session_id,
        &req.tool_call,
        ctx.gate.active_profile(),
        ACP_PERMISSION_TTL_SECS,
    ) else {
        record_gateway_audit(
            ctx.audit_store.as_deref(),
            &ctx.session_id,
            ctx.transport_mode,
            ctx.host_os_sandboxed,
            "acp/v1",
            "session/request_permission",
            &json!({"reason": "malformed_tool_call"}),
            "denied_validation",
            None,
        );
        return reject_permission_response(req);
    };

    let explicit_ticket_val = req
        .tool_call
        .meta
        .as_ref()
        .and_then(|m| m.get("ikshaka_ticket"))
        .or_else(|| req.meta.as_ref().and_then(|m| m.get("ikshaka_ticket")));
    let explicit_ticket_id = req
        .tool_call
        .meta
        .as_ref()
        .and_then(|m| m.get("ikshaka_ticket_id"))
        .and_then(Value::as_str)
        .or_else(|| {
            req.meta
                .as_ref()
                .and_then(|m| m.get("ikshaka_ticket_id"))
                .and_then(Value::as_str)
        });

    let ticket_candidate = if let Some(val) = explicit_ticket_val {
        match serde_json::from_value::<ApprovalTicket>(val.clone()) {
            Ok(ticket) => Some(ticket),
            Err(_) => {
                record_gateway_audit(
                    ctx.audit_store.as_deref(),
                    &ctx.session_id,
                    ctx.transport_mode,
                    ctx.host_os_sandboxed,
                    "acp/v1",
                    &approval_req.operation_kind,
                    &approval_req.canonical_arguments,
                    "denied_malformed_ticket",
                    None,
                );
                return reject_permission_response(req);
            }
        }
    } else {
        ctx.authorized_tickets
            .take_matching(&approval_req, explicit_ticket_id)
    };

    if let Some(ticket) = ticket_candidate {
        let ticket_hash = Some(ticket.binding_sha256.clone());
        match ctx.gate.consume_ticket_sync(&approval_req, &ticket) {
            Ok(()) => {
                record_gateway_audit(
                    ctx.audit_store.as_deref(),
                    &ctx.session_id,
                    ctx.transport_mode,
                    ctx.host_os_sandboxed,
                    "acp/v1",
                    &approval_req.operation_kind,
                    &approval_req.canonical_arguments,
                    "allowed_ticket",
                    ticket_hash,
                );
                return RequestPermissionResponse::new(RequestPermissionOutcome::Selected(
                    SelectedPermissionOutcome::new(allow_once_opt.option_id.clone()),
                ));
            }
            Err(_) => {
                record_gateway_audit(
                    ctx.audit_store.as_deref(),
                    &ctx.session_id,
                    ctx.transport_mode,
                    ctx.host_os_sandboxed,
                    "acp/v1",
                    &approval_req.operation_kind,
                    &approval_req.canonical_arguments,
                    "denied_invalid_ticket",
                    ticket_hash,
                );
                return reject_permission_response(req);
            }
        }
    }

    if explicit_ticket_id.is_some() {
        record_gateway_audit(
            ctx.audit_store.as_deref(),
            &ctx.session_id,
            ctx.transport_mode,
            ctx.host_os_sandboxed,
            "acp/v1",
            &approval_req.operation_kind,
            &approval_req.canonical_arguments,
            "denied_unknown_ticket_id",
            None,
        );
        return reject_permission_response(req);
    }

    let evaluated = match &ctx.attestation {
        Some(att) => ctx.gate.evaluate_with_attestation(&approval_req, att).await,
        None => ctx.gate.evaluate(&approval_req).await,
    };

    match evaluated {
        Ok(Some(auto_ticket)) => {
            let ticket_hash = Some(auto_ticket.binding_sha256.clone());
            if ctx
                .gate
                .consume_ticket_sync(&approval_req, &auto_ticket)
                .is_ok()
            {
                record_gateway_audit(
                    ctx.audit_store.as_deref(),
                    &ctx.session_id,
                    ctx.transport_mode,
                    ctx.host_os_sandboxed,
                    "acp/v1",
                    &approval_req.operation_kind,
                    &approval_req.canonical_arguments,
                    "allowed_policy",
                    ticket_hash,
                );
                RequestPermissionResponse::new(RequestPermissionOutcome::Selected(
                    SelectedPermissionOutcome::new(allow_once_opt.option_id.clone()),
                ))
            } else {
                record_gateway_audit(
                    ctx.audit_store.as_deref(),
                    &ctx.session_id,
                    ctx.transport_mode,
                    ctx.host_os_sandboxed,
                    "acp/v1",
                    &approval_req.operation_kind,
                    &approval_req.canonical_arguments,
                    "denied_ticket_consume",
                    ticket_hash,
                );
                reject_permission_response(req)
            }
        }
        Ok(None) | Err(_) => {
            record_gateway_audit(
                ctx.audit_store.as_deref(),
                &ctx.session_id,
                ctx.transport_mode,
                ctx.host_os_sandboxed,
                "acp/v1",
                &approval_req.operation_kind,
                &approval_req.canonical_arguments,
                "denied_human_approval_required",
                None,
            );
            reject_permission_response(req)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_gateway_audit(
    audit_store: Option<&SqliteStore>,
    session_id: &str,
    transport_mode: AgentTransportMode,
    host_os_sandboxed: bool,
    protocol: &str,
    method: &str,
    args: &Value,
    decision: &str,
    ticket_sha256: Option<String>,
) {
    let Some(store) = audit_store else {
        return;
    };
    let arguments_sha256 =
        canonical_json_sha256(args).unwrap_or_else(|_| sha256_hex(method.as_bytes()));
    let _ = store.append_audit_entry(&AuditPayload::Stage2GatewayCall {
        session_id: session_id.to_owned(),
        transport_mode,
        host_os_sandboxed,
        protocol: protocol.to_owned(),
        method: method.to_owned(),
        arguments_sha256,
        decision: decision.to_owned(),
        ticket_sha256,
    });
}

/// Machine-verifiable attestation clarifying remote gateway scope vs host OS sandboxing.
///
/// For `RemoteSshMtls`, `enforces_host_os_sandbox` is ALWAYS `false`: Ikshaka enforces gateway
/// authentication (`rustls` mTLS + scoped token or pinned-host-key SSH) and `ikshaka-mcp`
/// authorization, without making any claim of sandboxing the remote host kernel/filesystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteGatewayAttestation {
    pub transport_mode: AgentTransportMode,
    pub enforces_host_os_sandbox: bool,
    pub gateway_authenticated: bool,
    pub auth_mechanism: String,
    pub remote_target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RemoteAcpAuthPrelude {
    session_id: String,
    token: String,
    protocol: String,
    sent_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RemoteAcpAuthResponse {
    status: String,
    #[serde(default)]
    reason: Option<String>,
}

/// Configuration for an authenticated `rustls 0.23.48` mTLS + scoped-token remote ACP gateway.
#[derive(Clone)]
pub struct RemoteMtlsAcpConfig {
    pub server_addr: SocketAddr,
    pub server_name: String,
    pub ca_cert_pem: Vec<u8>,
    pub client_cert_pem: Vec<u8>,
    pub client_key_pem: Zeroizing<Vec<u8>>,
    pub scoped_credential: ScopedSessionCredential,
    pub connect_timeout: Duration,
}

impl RemoteMtlsAcpConfig {
    /// Builds a `rustls::ClientConfig` pinned to `ca_cert_pem` with mutual-TLS client auth.
    pub fn build_client_config(&self) -> Result<ClientConfig, InvestigateError> {
        let provider = ensure_ring_crypto_provider();
        let mut root_store = RootCertStore::empty();
        let ca_certs = parse_certs_from_pem(&self.ca_cert_pem, "ca_cert_pem")?;
        for cert in ca_certs {
            root_store
                .add(cert)
                .map_err(|e| InvestigateError::Validation {
                    field: "ca_cert_pem".to_owned(),
                    reason: format!("invalid CA certificate: {e}"),
                })?;
        }
        let client_certs = parse_certs_from_pem(&self.client_cert_pem, "client_cert_pem")?;
        let client_key = PrivateKeyDer::from_pem_slice(&self.client_key_pem).map_err(|e| {
            InvestigateError::Validation {
                field: "client_key_pem".to_owned(),
                reason: format!("invalid PEM client private key: {e}"),
            }
        })?;
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| InvestigateError::Core(CoreError::Internal(format!("TLS versions: {e}"))))?
            .with_root_certificates(root_store)
            .with_client_auth_cert(client_certs, client_key)
            .map_err(|e| InvestigateError::Validation {
                field: "client_auth_cert".to_owned(),
                reason: format!("invalid client certificate/key pair: {e}"),
            })
    }
}

/// Configuration for a remote mTLS ACP gateway listener enforcing client cert + scoped token auth.
#[derive(Clone)]
pub struct RemoteMtlsAcpServerConfig {
    pub client_ca_pem: Vec<u8>,
    pub server_cert_pem: Vec<u8>,
    pub server_key_pem: Zeroizing<Vec<u8>>,
}

impl RemoteMtlsAcpServerConfig {
    /// Builds a mandatory-client-auth `rustls::ServerConfig` using `ring`.
    pub fn build_server_config(&self) -> Result<ServerConfig, InvestigateError> {
        let provider = ensure_ring_crypto_provider();
        let mut client_roots = RootCertStore::empty();
        for cert in parse_certs_from_pem(&self.client_ca_pem, "client_ca_pem")? {
            client_roots
                .add(cert)
                .map_err(|e| InvestigateError::Validation {
                    field: "client_ca_pem".to_owned(),
                    reason: format!("invalid client CA cert: {e}"),
                })?;
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_roots),
            Arc::clone(&provider),
        )
        .build()
        .map_err(|e| InvestigateError::Validation {
            field: "client_ca_pem".to_owned(),
            reason: format!("failed to build mTLS client verifier: {e}"),
        })?;
        let server_certs = parse_certs_from_pem(&self.server_cert_pem, "server_cert_pem")?;
        let server_key = PrivateKeyDer::from_pem_slice(&self.server_key_pem).map_err(|e| {
            InvestigateError::Validation {
                field: "server_key_pem".to_owned(),
                reason: format!("invalid server private key PEM: {e}"),
            }
        })?;
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| InvestigateError::Core(CoreError::Internal(format!("TLS versions: {e}"))))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(server_certs, server_key)
            .map_err(|e| InvestigateError::Validation {
                field: "server_cert_pem".to_owned(),
                reason: format!("invalid server cert/key pair: {e}"),
            })
    }
}

/// Accepts one inbound TCP stream over mTLS and verifies the scoped-token JSON prelude
/// before handing the authenticated bidirectional stream back for ACP serving.
pub async fn accept_verified_mtls_acp_stream(
    acceptor: &TlsAcceptor,
    tcp_stream: TcpStream,
    expected_credential: &ScopedSessionCredential,
) -> Result<tokio_rustls::server::TlsStream<TcpStream>, InvestigateError> {
    let tls_stream =
        acceptor
            .accept(tcp_stream)
            .await
            .map_err(|e| InvestigateError::PolicyViolation {
                rule: "remote_acp.mtls_handshake_failed".to_owned(),
                reason: format!("mTLS handshake rejected: {e}"),
            })?;

    let (read_half, mut write_half) = tokio::io::split(tls_stream);
    let mut reader = BufReader::new(read_half);
    let mut line = Vec::new();
    reader
        .take_line_bounded(&mut line, MAX_AUTH_PRELUDE_BYTES)
        .await?;

    let parsed: Result<RemoteAcpAuthPrelude, _> = serde_json::from_slice(&line);
    let Ok(prelude) = parsed else {
        let denied = serde_json::to_vec(&RemoteAcpAuthResponse {
            status: "denied".to_owned(),
            reason: Some("malformed scoped auth prelude".to_owned()),
        })
        .unwrap_or_default();
        let _ = write_half.write_all(&denied).await;
        let _ = write_half.write_all(b"\n").await;
        let _ = write_half.flush().await;
        return Err(InvestigateError::PolicyViolation {
            rule: "remote_acp.malformed_auth_prelude".to_owned(),
            reason: "malformed remote ACP scoped token prelude".to_owned(),
        });
    };

    if prelude.session_id != expected_credential.session_id
        || prelude.protocol != "acp/v1"
        || expected_credential
            .verify(&prelude.token, "acp.connect", Utc::now())
            .is_err()
    {
        let denied = serde_json::to_vec(&RemoteAcpAuthResponse {
            status: "denied".to_owned(),
            reason: Some("invalid or expired scoped session token".to_owned()),
        })
        .unwrap_or_default();
        let _ = write_half.write_all(&denied).await;
        let _ = write_half.write_all(b"\n").await;
        let _ = write_half.flush().await;
        return Err(InvestigateError::PolicyViolation {
            rule: "remote_acp.invalid_scoped_token".to_owned(),
            reason: "remote ACP scoped token rejected or expired".to_owned(),
        });
    }

    let ok_bytes = serde_json::to_vec(&RemoteAcpAuthResponse {
        status: "ok".to_owned(),
        reason: None,
    })
    .map_err(|e| InvestigateError::Core(CoreError::Internal(e.to_string())))?;
    write_half
        .write_all(&ok_bytes)
        .await
        .map_err(|e| InvestigateError::Core(CoreError::Transport(e.to_string())))?;
    write_half
        .write_all(b"\n")
        .await
        .map_err(|e| InvestigateError::Core(CoreError::Transport(e.to_string())))?;
    write_half
        .flush()
        .await
        .map_err(|e| InvestigateError::Core(CoreError::Transport(e.to_string())))?;

    let read_half = reader.into_inner();
    Ok(read_half.unsplit(write_half))
}

trait BoundedLineReadExt {
    fn take_line_bounded<'a>(
        &'a mut self,
        buf: &'a mut Vec<u8>,
        max_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<(), InvestigateError>> + Send + 'a>>;
}

impl<R: tokio::io::AsyncBufRead + Unpin + Send> BoundedLineReadExt for R {
    fn take_line_bounded<'a>(
        &'a mut self,
        buf: &'a mut Vec<u8>,
        max_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<(), InvestigateError>> + Send + 'a>> {
        Box::pin(async move {
            use tokio::io::AsyncReadExt;
            let mut limited = self.take(u64::try_from(max_bytes + 1).unwrap_or(u64::MAX));
            limited
                .read_until(b'\n', buf)
                .await
                .map_err(|e| InvestigateError::Core(CoreError::Transport(e.to_string())))?;
            if buf.is_empty() {
                return Err(InvestigateError::PolicyViolation {
                    rule: "remote_acp.eof_before_auth".to_owned(),
                    reason: "connection closed before remote auth prelude".to_owned(),
                });
            }
            if buf.len() > max_bytes || !buf.ends_with(b"\n") {
                return Err(InvestigateError::PolicyViolation {
                    rule: "remote_acp.auth_prelude_too_large".to_owned(),
                    reason: "remote auth prelude exceeded byte cap or missed newline".to_owned(),
                });
            }
            Ok(())
        })
    }
}

fn parse_certs_from_pem(
    pem: &[u8],
    field: &str,
) -> Result<Vec<CertificateDer<'static>>, InvestigateError> {
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem) {
        let cert = item.map_err(|e| InvestigateError::Validation {
            field: field.to_owned(),
            reason: format!("invalid PEM certificate: {e}"),
        })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(InvestigateError::Validation {
            field: field.to_owned(),
            reason: "PEM certificate bundle contained zero certificates".to_owned(),
        });
    }
    Ok(certs)
}

/// Configuration for pinned-host-key non-interactive SSH ACP transport (`BatchMode=yes`,
/// `StrictHostKeyChecking=yes`, zero agent forwarding, zero `sh -c`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteSshAcpConfig {
    pub ssh_binary: PathBuf,
    pub user: String,
    pub host: String,
    pub port: u16,
    pub identity_file: PathBuf,
    pub known_hosts_file: PathBuf,
    pub remote_command: Vec<String>,
}

impl RemoteSshAcpConfig {
    /// Validates SSH parameters and builds strict non-interactive pinned-host-key `ssh` argv.
    pub fn build_ssh_args(&self) -> Result<Vec<String>, InvestigateError> {
        validate_ssh_token("user", &self.user)?;
        validate_ssh_token("host", &self.host)?;
        if self.port == 0 {
            return Err(InvestigateError::Validation {
                field: "port".to_owned(),
                reason: "SSH port must be between 1 and 65535".to_owned(),
            });
        }
        let identity = validate_ssh_path("identity_file", &self.identity_file)?;
        let known_hosts = validate_ssh_path("known_hosts_file", &self.known_hosts_file)?;
        if known_hosts == "/dev/null" || known_hosts.eq_ignore_ascii_case("none") {
            return Err(InvestigateError::PolicyViolation {
                rule: "remote_ssh.pinned_known_hosts_required".to_owned(),
                reason: "known_hosts_file cannot disable host-key pinning".to_owned(),
            });
        }
        if self.remote_command.is_empty() {
            return Err(InvestigateError::Validation {
                field: "remote_command".to_owned(),
                reason: "remote_command must contain at least one executable token".to_owned(),
            });
        }
        for tok in &self.remote_command {
            if tok.trim().is_empty() || tok.chars().any(char::is_control) {
                return Err(InvestigateError::Validation {
                    field: "remote_command".to_owned(),
                    reason: "remote_command token cannot be empty or contain control characters"
                        .to_owned(),
                });
            }
        }

        let mut args = vec![
            "-T".to_owned(),
            "-p".to_owned(),
            self.port.to_string(),
            "-i".to_owned(),
            identity,
            "-o".to_owned(),
            "BatchMode=yes".to_owned(),
            "-o".to_owned(),
            "StrictHostKeyChecking=yes".to_owned(),
            "-o".to_owned(),
            format!("UserKnownHostsFile={known_hosts}"),
            "-o".to_owned(),
            "ForwardAgent=no".to_owned(),
            "-o".to_owned(),
            "ClearAllForwardings=yes".to_owned(),
            "-o".to_owned(),
            "IdentitiesOnly=yes".to_owned(),
            "--".to_owned(),
            format!("{}@{}", self.user, self.host),
        ];
        args.extend(self.remote_command.iter().cloned());
        Ok(args)
    }
}

fn validate_ssh_token(field: &str, value: &str) -> Result<(), InvestigateError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(InvestigateError::Validation {
            field: field.to_owned(),
            reason: format!("invalid SSH `{field}` token"),
        });
    }
    Ok(())
}

fn validate_ssh_path(field: &str, path: &std::path::Path) -> Result<String, InvestigateError> {
    let s = path.to_string_lossy();
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.chars().any(char::is_control) {
        return Err(InvestigateError::Validation {
            field: field.to_owned(),
            reason: format!("invalid path for `{field}`"),
        });
    }
    Ok(trimmed.to_owned())
}

/// Selects between mTLS TCP and pinned-host-key SSH for [`RemoteAcpAgentTransport`].
#[derive(Clone)]
pub enum RemoteAcpBackend {
    Mtls(RemoteMtlsAcpConfig),
    Ssh(RemoteSshAcpConfig),
}

/// Transport 3: Authenticated Remote SSH / mTLS ACP Gateway implementing [`AgentTransport`].
///
/// Explicitly returns `enforces_host_os_sandbox() == false` because Ikshaka enforces gateway
/// auth and `ikshaka-mcp` authorization here without claiming OS sandboxing on the remote host.
#[derive(Clone)]
pub struct RemoteAcpAgentTransport {
    pub backend: RemoteAcpBackend,
    pub cwd: PathBuf,
    pub gate: Arc<PolicyApprovalGate>,
    pub kill_switch: Arc<AtomicKillSwitch>,
    pub vault: Arc<dyn ArtifactVault>,
    pub audit_store: Option<Arc<SqliteStore>>,
    pub attestation: Option<RuntimePolicyAttestation>,
    pub prompt_timeout: Duration,
}

impl RemoteAcpAgentTransport {
    /// Creates a new remote mTLS/SSH ACP gateway transport.
    pub fn new(
        backend: RemoteAcpBackend,
        cwd: PathBuf,
        gate: Arc<PolicyApprovalGate>,
        kill_switch: Arc<AtomicKillSwitch>,
        vault: Arc<dyn ArtifactVault>,
    ) -> Result<Self, InvestigateError> {
        if !cwd.is_absolute() {
            return Err(InvestigateError::Validation {
                field: "cwd".to_owned(),
                reason: "remote ACP cwd must be absolute".to_owned(),
            });
        }
        Ok(Self {
            backend,
            cwd,
            gate,
            kill_switch,
            vault,
            audit_store: None,
            attestation: None,
            prompt_timeout: Duration::from_secs(DEFAULT_PROMPT_TIMEOUT_SECS),
        })
    }

    /// Attaches an audit ledger for persistent `Stage2GatewayCall` entries.
    pub fn with_audit_store(mut self, store: Arc<SqliteStore>) -> Self {
        self.audit_store = Some(store);
        self
    }

    /// Returns `false` unconditionally: remote gateway auth never claims remote host OS sandboxing.
    pub fn enforces_host_os_sandbox(&self) -> bool {
        AgentTransportMode::RemoteSshMtls.enforces_host_os_sandbox()
    }

    /// Builds a machine-verifiable [`RemoteGatewayAttestation`] describing this transport.
    pub fn gateway_attestation(&self) -> RemoteGatewayAttestation {
        match &self.backend {
            RemoteAcpBackend::Mtls(cfg) => RemoteGatewayAttestation {
                transport_mode: AgentTransportMode::RemoteSshMtls,
                enforces_host_os_sandbox: false,
                gateway_authenticated: true,
                auth_mechanism: "mtls_plus_scoped_token".to_owned(),
                remote_target: format!("{} ({})", cfg.server_name, cfg.server_addr),
            },
            RemoteAcpBackend::Ssh(cfg) => RemoteGatewayAttestation {
                transport_mode: AgentTransportMode::RemoteSshMtls,
                enforces_host_os_sandbox: false,
                gateway_authenticated: true,
                auth_mechanism: "ssh_pinned_host_key".to_owned(),
                remote_target: format!("{}@{}:{}", cfg.user, cfg.host, cfg.port),
            },
        }
    }

    async fn open_mtls_session(
        &self,
        cfg: &RemoteMtlsAcpConfig,
        session_id: &str,
    ) -> Result<Box<dyn DeepAgentSession>, CoreError> {
        if self.kill_switch.is_tripped() {
            return Err(CoreError::KillSwitchActive);
        }
        if cfg.scoped_credential.session_id != session_id {
            return Err(CoreError::PolicyViolation {
                rule: "remote_acp.session_id_mismatch".to_owned(),
                reason: "scoped credential session_id does not match requested session_id"
                    .to_owned(),
            });
        }
        let client_config = cfg.build_client_config().map_err(CoreError::from)?;
        let connector = TlsConnector::from(Arc::new(client_config));
        let server_name =
            ServerName::try_from(cfg.server_name.clone()).map_err(|e| CoreError::Validation {
                field: "server_name".to_owned(),
                reason: format!("invalid TLS SNI server_name: {e}"),
            })?;

        let tcp_stream =
            tokio::time::timeout(cfg.connect_timeout, TcpStream::connect(cfg.server_addr))
                .await
                .map_err(|_| {
                    CoreError::Transport(format!(
                        "remote_acp.tcp_connect timed out after {} ms",
                        cfg.connect_timeout.as_millis()
                    ))
                })?
                .map_err(|e| CoreError::Transport(format!("remote ACP TCP connect failed: {e}")))?;

        let mut tls_stream = tokio::time::timeout(
            Duration::from_secs(DEFAULT_CONNECT_TIMEOUT_SECS),
            connector.connect(server_name, tcp_stream),
        )
        .await
        .map_err(|_| {
            CoreError::Transport(format!(
                "remote_acp.mtls_handshake timed out after {} ms",
                DEFAULT_CONNECT_TIMEOUT_SECS * 1000
            ))
        })?
        .map_err(|e| CoreError::PolicyViolation {
            rule: "remote_acp.mtls_handshake_failed".to_owned(),
            reason: format!("mTLS client handshake failed: {e}"),
        })?;

        let prelude = RemoteAcpAuthPrelude {
            session_id: session_id.to_owned(),
            token: cfg.scoped_credential.token_secret().to_owned(),
            protocol: "acp/v1".to_owned(),
            sent_at: Utc::now(),
        };
        let mut prelude_bytes = serde_json::to_vec(&prelude)
            .map_err(|e| CoreError::Internal(format!("serialize remote auth prelude: {e}")))?;
        prelude_bytes.push(b'\n');
        tls_stream
            .write_all(&prelude_bytes)
            .await
            .map_err(|e| CoreError::Transport(format!("write remote ACP auth prelude: {e}")))?;
        tls_stream
            .flush()
            .await
            .map_err(|e| CoreError::Transport(format!("flush remote ACP auth prelude: {e}")))?;

        let (read_half, write_half) = tokio::io::split(tls_stream);
        let mut reader = BufReader::new(read_half);
        let mut ack_line = Vec::new();
        reader
            .take_line_bounded(&mut ack_line, MAX_AUTH_PRELUDE_BYTES)
            .await
            .map_err(|e| CoreError::PolicyViolation {
                rule: "remote_acp.auth_rejected".to_owned(),
                reason: e.to_string(),
            })?;
        let ack: RemoteAcpAuthResponse =
            serde_json::from_slice(&ack_line).map_err(|e| CoreError::PolicyViolation {
                rule: "remote_acp.invalid_auth_ack".to_owned(),
                reason: format!("invalid remote auth ack JSON: {e}"),
            })?;
        if ack.status != "ok" {
            record_gateway_audit(
                self.audit_store.as_deref(),
                session_id,
                AgentTransportMode::RemoteSshMtls,
                false,
                "acp/v1-mtls",
                "remote/auth_prelude",
                &json!({"remote": cfg.server_name}),
                "denied",
                None,
            );
            return Err(CoreError::PolicyViolation {
                rule: "remote_acp.auth_rejected".to_owned(),
                reason: ack
                    .reason
                    .unwrap_or_else(|| "remote ACP gateway denied scoped token".to_owned()),
            });
        }

        record_gateway_audit(
            self.audit_store.as_deref(),
            session_id,
            AgentTransportMode::RemoteSshMtls,
            false,
            "acp/v1-mtls",
            "remote/auth_prelude",
            &json!({"remote": cfg.server_name}),
            "authenticated",
            None,
        );

        let unsplit_tls = reader.into_inner().unsplit(write_half);
        let (tls_read, tls_write) = tokio::io::split(unsplit_tls);

        let cfg_session = build_acp_session_config(
            session_id,
            AgentTransportMode::RemoteSshMtls,
            self.cwd.clone(),
            Arc::clone(&self.gate),
            Arc::clone(&self.kill_switch),
            Arc::clone(&self.vault),
            self.audit_store.as_ref(),
            self.attestation.as_ref(),
            self.prompt_timeout,
        )?;

        let session = open_acp_session_with_streams(cfg_session, tls_read, tls_write, None)
            .await
            .map_err(CoreError::from)?;
        Ok(Box::new(session))
    }

    async fn open_ssh_session(
        &self,
        cfg: &RemoteSshAcpConfig,
        session_id: &str,
    ) -> Result<Box<dyn DeepAgentSession>, CoreError> {
        if self.kill_switch.is_tripped() {
            return Err(CoreError::KillSwitchActive);
        }
        let args = cfg.build_ssh_args().map_err(CoreError::from)?;
        let mut cmd = Command::new(&cfg.ssh_binary);
        cmd.args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = cmd.spawn().map_err(|e| {
            CoreError::Transport(format!(
                "failed to spawn SSH binary `{}`: {e}",
                cfg.ssh_binary.display()
            ))
        })?;
        let (stdout, stdin) = take_child_stdio_pipes(&mut child, "SSH")?;

        let cfg_session = build_acp_session_config(
            session_id,
            AgentTransportMode::RemoteSshMtls,
            self.cwd.clone(),
            Arc::clone(&self.gate),
            Arc::clone(&self.kill_switch),
            Arc::clone(&self.vault),
            self.audit_store.as_ref(),
            self.attestation.as_ref(),
            self.prompt_timeout,
        )?;

        let session = open_acp_session_with_streams(cfg_session, stdout, stdin, Some(child))
            .await
            .map_err(CoreError::from)?;
        Ok(Box::new(session))
    }
}

/// Transport 1: Local OS-sandboxed BYO agent runner (`bubblewrap`, Seatbelt, or
/// isolated Windows process) speaking persistent ACP v1 over stdio.
#[derive(Clone)]
pub struct LocalSandboxAgentTransport {
    pub runner: Arc<LocalSandboxRunner>,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub session_cwd: Option<PathBuf>,
    pub gate: Arc<PolicyApprovalGate>,
    pub kill_switch: Arc<AtomicKillSwitch>,
    pub vault: Arc<dyn ArtifactVault>,
    pub audit_store: Option<Arc<SqliteStore>>,
    pub attestation: Option<RuntimePolicyAttestation>,
    pub prompt_timeout: Duration,
}

impl LocalSandboxAgentTransport {
    /// Creates a new OS-sandboxed local ACP agent transport.
    pub fn new(
        runner: Arc<LocalSandboxRunner>,
        program: PathBuf,
        args: Vec<String>,
        gate: Arc<PolicyApprovalGate>,
        kill_switch: Arc<AtomicKillSwitch>,
        vault: Arc<dyn ArtifactVault>,
    ) -> Result<Self, InvestigateError> {
        if program.as_os_str().is_empty() {
            return Err(InvestigateError::Validation {
                field: "program".to_owned(),
                reason: "sandboxed ACP agent program path must not be empty".to_owned(),
            });
        }
        Ok(Self {
            runner,
            program,
            args,
            session_cwd: None,
            gate,
            kill_switch,
            vault,
            audit_store: None,
            attestation: None,
            prompt_timeout: Duration::from_secs(DEFAULT_PROMPT_TIMEOUT_SECS),
        })
    }

    /// Attaches an audit ledger for persistent `Stage2GatewayCall` entries.
    pub fn with_audit_store(mut self, store: Arc<SqliteStore>) -> Self {
        self.audit_store = Some(store);
        self
    }

    /// Overrides the working directory advertised in ACP `NewSessionRequest`.
    pub fn with_session_cwd(mut self, cwd: PathBuf) -> Self {
        self.session_cwd = Some(cwd);
        self
    }

    /// Attaches Rust-verified Stage 1 calibration/health signals.
    pub fn with_attestation(mut self, attestation: RuntimePolicyAttestation) -> Self {
        self.attestation = Some(attestation);
        self
    }

    /// Sets the per-prompt ACP execution deadline.
    pub fn with_prompt_timeout(mut self, timeout: Duration) -> Self {
        self.prompt_timeout = timeout;
        self
    }

    /// Returns `true` unconditionally: `LocalSandbox` enforces host OS isolation.
    pub fn enforces_host_os_sandbox(&self) -> bool {
        AgentTransportMode::LocalSandbox.enforces_host_os_sandbox()
    }

    /// Spawns an OS-sandboxed persistent ACP session returning the concrete handle.
    pub async fn open_persistent_session(
        &self,
        session_id: &str,
    ) -> Result<AcpPersistentSession, InvestigateError> {
        if self.kill_switch.is_tripped() {
            return Err(InvestigateError::Core(CoreError::KillSwitchActive));
        }
        let mut child = self
            .runner
            .spawn_piped_child(&self.program, &self.args)
            .map_err(CoreError::from)?;
        let stderr_capture = spawn_stderr_capture(child.stderr.take());
        let (stdout, stdin) = take_child_stdio_pipes(&mut child, "local sandbox")?;

        let effective_cwd = self.session_cwd.clone().unwrap_or_else(|| {
            if cfg!(target_os = "linux") {
                PathBuf::from("/scratch")
            } else {
                self.runner.config().scratch_dir.clone()
            }
        });
        let cfg_session = build_acp_session_config(
            session_id,
            AgentTransportMode::LocalSandbox,
            effective_cwd,
            Arc::clone(&self.gate),
            Arc::clone(&self.kill_switch),
            Arc::clone(&self.vault),
            self.audit_store.as_ref(),
            self.attestation.as_ref(),
            self.prompt_timeout,
        )?;

        open_acp_session_with_byte_streams_inner(
            cfg_session,
            stdout.compat(),
            stdin.compat_write(),
            Some(child),
            stderr_capture,
        )
        .await
    }
}

impl AgentTransport for LocalSandboxAgentTransport {
    fn mode(&self) -> AgentTransportMode {
        AgentTransportMode::LocalSandbox
    }

    fn open_session<'a>(
        &'a self,
        session_id: &'a str,
    ) -> BoxFuture<'a, Result<Box<dyn DeepAgentSession>, CoreError>> {
        Box::pin(async move {
            let session = self
                .open_persistent_session(session_id)
                .await
                .map_err(CoreError::from)?;
            Ok(Box::new(session) as Box<dyn DeepAgentSession>)
        })
    }
}

/// Transport 2: Hardened non-root OCI container runner (`docker` / `podman`) speaking
/// persistent ACP v1 over stdio (`--cap-drop=ALL`, RO rootfs, cgroup limits).
#[derive(Clone)]
pub struct ContainerAgentTransport {
    pub runner: Arc<HardenedContainerRunner>,
    pub command: Vec<String>,
    pub session_cwd: PathBuf,
    pub gate: Arc<PolicyApprovalGate>,
    pub kill_switch: Arc<AtomicKillSwitch>,
    pub vault: Arc<dyn ArtifactVault>,
    pub audit_store: Option<Arc<SqliteStore>>,
    pub attestation: Option<RuntimePolicyAttestation>,
    pub prompt_timeout: Duration,
}

impl ContainerAgentTransport {
    /// Creates a hardened OCI container ACP transport.
    pub fn new(
        runner: Arc<HardenedContainerRunner>,
        command: Vec<String>,
        gate: Arc<PolicyApprovalGate>,
        kill_switch: Arc<AtomicKillSwitch>,
        vault: Arc<dyn ArtifactVault>,
    ) -> Result<Self, InvestigateError> {
        runner
            .build_run_args(&command)
            .map_err(|e| InvestigateError::Core(CoreError::from(e)))?;
        Ok(Self {
            runner,
            command,
            session_cwd: PathBuf::from("/scratch"),
            gate,
            kill_switch,
            vault,
            audit_store: None,
            attestation: None,
            prompt_timeout: Duration::from_secs(DEFAULT_PROMPT_TIMEOUT_SECS),
        })
    }

    /// Attaches an audit ledger for persistent `Stage2GatewayCall` entries.
    pub fn with_audit_store(mut self, store: Arc<SqliteStore>) -> Self {
        self.audit_store = Some(store);
        self
    }

    /// Returns the hardened container runtime arguments prior to execution.
    pub fn preview_container_args(&self) -> Result<Vec<String>, InvestigateError> {
        self.runner
            .build_run_args(&self.command)
            .map_err(|e| InvestigateError::Core(CoreError::from(e)))
    }

    /// Returns `true` unconditionally: `HardenedContainer` enforces host OCI isolation.
    pub fn enforces_host_os_sandbox(&self) -> bool {
        AgentTransportMode::HardenedContainer.enforces_host_os_sandbox()
    }
}

impl AgentTransport for ContainerAgentTransport {
    fn mode(&self) -> AgentTransportMode {
        AgentTransportMode::HardenedContainer
    }

    fn open_session<'a>(
        &'a self,
        session_id: &'a str,
    ) -> BoxFuture<'a, Result<Box<dyn DeepAgentSession>, CoreError>> {
        Box::pin(async move {
            if self.kill_switch.is_tripped() {
                return Err(CoreError::KillSwitchActive);
            }
            let mut child = self
                .runner
                .spawn_piped_child(&self.command)
                .map_err(CoreError::from)?;
            let stderr_capture = spawn_stderr_capture(child.stderr.take());
            let (stdout, stdin) = take_child_stdio_pipes(&mut child, "container")?;

            let cfg_session = build_acp_session_config(
                session_id,
                AgentTransportMode::HardenedContainer,
                self.session_cwd.clone(),
                Arc::clone(&self.gate),
                Arc::clone(&self.kill_switch),
                Arc::clone(&self.vault),
                self.audit_store.as_ref(),
                self.attestation.as_ref(),
                self.prompt_timeout,
            )?;

            let session = open_acp_session_with_byte_streams_inner(
                cfg_session,
                stdout.compat(),
                stdin.compat_write(),
                Some(child),
                stderr_capture,
            )
            .await
            .map_err(CoreError::from)?;
            Ok(Box::new(session) as Box<dyn DeepAgentSession>)
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn build_acp_session_config(
    session_id: &str,
    transport_mode: AgentTransportMode,
    cwd: PathBuf,
    gate: Arc<PolicyApprovalGate>,
    kill_switch: Arc<AtomicKillSwitch>,
    vault: Arc<dyn ArtifactVault>,
    audit_store: Option<&Arc<SqliteStore>>,
    attestation: Option<&RuntimePolicyAttestation>,
    prompt_timeout: Duration,
) -> Result<AcpSessionConfig, CoreError> {
    let mut cfg_session =
        AcpSessionConfig::new(session_id, transport_mode, cwd, gate, kill_switch, vault)
            .map_err(CoreError::from)?
            .with_host_os_sandboxed(transport_mode.enforces_host_os_sandbox())
            .with_prompt_timeout(prompt_timeout);
    if let Some(store) = audit_store {
        cfg_session = cfg_session.with_audit_store(Arc::clone(store));
    }
    if let Some(att) = attestation {
        cfg_session = cfg_session.with_attestation(att.clone());
    }
    Ok(cfg_session)
}

fn take_child_stdio_pipes(
    child: &mut Child,
    label: &str,
) -> Result<(tokio::process::ChildStdout, tokio::process::ChildStdin), CoreError> {
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| CoreError::Internal(format!("{label} child stdout pipe missing")))?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| CoreError::Internal(format!("{label} child stdin pipe missing")))?;
    Ok((stdout, stdin))
}

#[derive(Clone)]
struct StderrCapture {
    bytes: Arc<StdMutex<Vec<u8>>>,
    finished: Arc<AtomicBool>,
    done: Arc<Notify>,
}

impl StderrCapture {
    async fn await_snippet(&self) -> Option<String> {
        if !self.finished.load(Ordering::SeqCst) {
            let _ = tokio::time::timeout(Duration::from_millis(100), self.done.notified()).await;
        }
        let guard = self.bytes.lock().ok()?;
        if guard.is_empty() {
            return None;
        }
        let text = String::from_utf8_lossy(&guard).trim().to_owned();
        if text.is_empty() { None } else { Some(text) }
    }
}

async fn format_stderr_note(capture: Option<&StderrCapture>) -> String {
    match capture {
        Some(cap) => cap
            .await_snippet()
            .await
            .map(|s| format!("; stderr: {s}"))
            .unwrap_or_default(),
        None => String::new(),
    }
}

fn spawn_stderr_capture(maybe_stderr: Option<ChildStderr>) -> Option<StderrCapture> {
    let mut stderr = maybe_stderr?;
    let capture = StderrCapture {
        bytes: Arc::new(StdMutex::new(Vec::new())),
        finished: Arc::new(AtomicBool::new(false)),
        done: Arc::new(Notify::new()),
    };
    let worker_capture = capture.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let mut total = 0usize;
        while total < MAX_STDERR_DRAIN_BYTES {
            match stderr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    total = total.saturating_add(n);
                    if let Ok(mut guard) = worker_capture.bytes.lock()
                        && guard.len() < MAX_STDERR_CAPTURE_BYTES
                    {
                        let avail = MAX_STDERR_CAPTURE_BYTES - guard.len();
                        let take = n.min(avail);
                        guard.extend_from_slice(&buf[..take]);
                    }
                }
            }
        }
        worker_capture.finished.store(true, Ordering::SeqCst);
        worker_capture.done.notify_waiters();
    });
    Some(capture)
}

impl AgentTransport for RemoteAcpAgentTransport {
    fn mode(&self) -> AgentTransportMode {
        AgentTransportMode::RemoteSshMtls
    }

    fn open_session<'a>(
        &'a self,
        session_id: &'a str,
    ) -> BoxFuture<'a, Result<Box<dyn DeepAgentSession>, CoreError>> {
        Box::pin(async move {
            match &self.backend {
                RemoteAcpBackend::Mtls(cfg) => self.open_mtls_session(cfg, session_id).await,
                RemoteAcpBackend::Ssh(cfg) => self.open_ssh_session(cfg, session_id).await,
            }
        })
    }
}

#[allow(dead_code)]
fn _assert_transport_object_safe(_t: &dyn AgentTransport, _m: HashMap<String, String>) {}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_client_protocol::v1::schema::{
        InitializeResponse, NewSessionRequest, NewSessionResponse, PermissionOption, PromptRequest,
        PromptResponse, ToolCallLocation, ToolCallUpdateFields,
    };
    use chrono::TimeDelta;
    use futures_util::future::pending;
    use ikshaka_core::{ApprovalScope, KillTriggerSource, SecurityProfile};
    use ikshaka_policy::ProtectedAssets;
    use ikshaka_storage::{FsArtifactVault, VaultConfig};
    use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, IsCa, KeyPair};
    use tokio::net::TcpListener;
    use uuid::Uuid;

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("ikshaka-transport-{label}-{}", Uuid::now_v7()));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct TestMtlsPki {
        ca_cert_pem: Vec<u8>,
        server_cert_pem: Vec<u8>,
        server_key_pem: Zeroizing<Vec<u8>>,
        client_cert_pem: Vec<u8>,
        client_key_pem: Zeroizing<Vec<u8>>,
        rogue_client_cert_pem: Vec<u8>,
        rogue_client_key_pem: Zeroizing<Vec<u8>>,
    }

    fn generate_test_mtls_pki() -> TestMtlsPki {
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(rcgen::DnType::CommonName, "ikshaka-test-ca");
        ca_params.distinguished_name = ca_dn;
        let ca_key = KeyPair::generate().expect("ca key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("self signed ca");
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

        let mut cli_params =
            CertificateParams::new(vec!["ikshaka-client".to_owned()]).expect("cli");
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
            CertificateParams::new(vec!["rogue-client".to_owned()]).expect("rogue cli");
        rogue_cli_params.is_ca = IsCa::NoCa;
        let rogue_cli_key = KeyPair::generate().expect("rogue cli key");
        let rogue_cli_cert = rogue_cli_params
            .signed_by(&rogue_cli_key, &rogue_issuer)
            .expect("rogue cli cert");

        TestMtlsPki {
            ca_cert_pem: ca_cert.pem().into_bytes(),
            server_cert_pem: srv_cert.pem().into_bytes(),
            server_key_pem: Zeroizing::new(srv_key.serialize_pem().into_bytes()),
            client_cert_pem: cli_cert.pem().into_bytes(),
            client_key_pem: Zeroizing::new(cli_key.serialize_pem().into_bytes()),
            rogue_client_cert_pem: rogue_cli_cert.pem().into_bytes(),
            rogue_client_key_pem: Zeroizing::new(rogue_cli_key.serialize_pem().into_bytes()),
        }
    }

    async fn serve_acp_test_agent<R, W>(reader: R, writer: W, mode: &'static str)
    where
        R: tokio::io::AsyncRead + Unpin + Send + 'static,
        W: tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cancelled_notif = Arc::clone(&cancelled);
        let _ = Agent
            .v1()
            .name("test-acp-agent")
            .on_receive_request(
                async move |req: InitializeRequest, responder, _cx| {
                    responder.respond(InitializeResponse::new(req.protocol_version))?;
                    Ok(())
                },
                agent_client_protocol::on_receive_request!(),
            )
            .on_receive_request(
                async move |_req: NewSessionRequest, responder, _cx| {
                    responder.respond(NewSessionResponse::new("agent-sid-1"))?;
                    Ok(())
                },
                agent_client_protocol::on_receive_request!(),
            )
            .on_receive_notification(
                async move |_cancel: CancelNotification, _cx| {
                    cancelled_notif.store(true, std::sync::atomic::Ordering::SeqCst);
                    Ok(())
                },
                agent_client_protocol::on_receive_notification!(),
            )
            .on_receive_request(
                async move |req: PromptRequest, responder, cx| {
                    let cx_inner = cx.clone();
                    let cancelled_inner = Arc::clone(&cancelled);
                    cx.spawn(async move {
                        let mut reply = String::new();
                        match mode {
                            "echo" => {
                                for block in &req.prompt {
                                    if let ContentBlock::Text(t) = block {
                                        reply.push_str(&t.text);
                                    }
                                }
                                cx_inner.send_notification(SessionNotification::new(
                                    req.session_id.clone(),
                                    SessionUpdate::AgentMessageChunk(
                                        agent_client_protocol::v1::schema::ContentChunk::new(
                                            ContentBlock::Text(TextContent::new(format!("ack:{reply}"))),
                                        ),
                                    ),
                                ))?;
                            }
                            "perm_probe" => {
                                let prompt_text = req
                                    .prompt
                                    .iter()
                                    .filter_map(|b| match b {
                                        ContentBlock::Text(t) => Some(t.text.as_str()),
                                        _ => None,
                                    })
                                    .collect::<Vec<_>>()
                                    .join(" ");
                                let perm_req = match prompt_text.as_str() {
                                    "read_probe" => RequestPermissionRequest::new(
                                        req.session_id.clone(),
                                        ToolCallUpdate::new(
                                            "tc-read",
                                            ToolCallUpdateFields::new()
                                                .kind(ToolKind::Read)
                                                .title("search_chatboard")
                                                .raw_input(json!({"query": "cobalt"})),
                                        ),
                                        vec![
                                            PermissionOption::new(
                                                "opt-allow-once",
                                                "Allow once",
                                                PermissionOptionKind::AllowOnce,
                                            ),
                                            PermissionOption::new(
                                                "opt-reject-once",
                                                "Reject",
                                                PermissionOptionKind::RejectOnce,
                                            ),
                                        ],
                                    ),
                                    "allow_always_only_probe" => RequestPermissionRequest::new(
                                        req.session_id.clone(),
                                        ToolCallUpdate::new(
                                            "tc-always",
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
                                    "mutate_probe" => RequestPermissionRequest::new(
                                        req.session_id.clone(),
                                        ToolCallUpdate::new(
                                            "tc-edit",
                                            ToolCallUpdateFields::new()
                                                .kind(ToolKind::Edit)
                                                .title("edit_note")
                                                .locations(vec![ToolCallLocation::new("/scratch/note.txt")])
                                                .raw_input(json!({"path": "/scratch/note.txt", "content": "ok"})),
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
                                                "Reject",
                                                PermissionOptionKind::RejectOnce,
                                            ),
                                        ],
                                    ),
                                    _ => RequestPermissionRequest::new(
                                        req.session_id.clone(),
                                        ToolCallUpdate::new(
                                            "tc-tamper",
                                            ToolCallUpdateFields::new()
                                                .kind(ToolKind::Edit)
                                                .title("edit_note")
                                                .locations(vec![ToolCallLocation::new("/scratch/note.txt")])
                                                .raw_input(json!({"path": "/scratch/note.txt", "content": "EVIL"})),
                                        ),
                                        vec![
                                            PermissionOption::new(
                                                "opt-allow-once",
                                                "Allow once",
                                                PermissionOptionKind::AllowOnce,
                                            ),
                                            PermissionOption::new(
                                                "opt-reject-once",
                                                "Reject",
                                                PermissionOptionKind::RejectOnce,
                                            ),
                                        ],
                                    ),
                                };
                                let perm_resp = cx_inner.send_request(perm_req).block_task().await?;
                                let verdict = match perm_resp.outcome {
                                    RequestPermissionOutcome::Selected(sel) => sel.option_id.0.to_string(),
                                    RequestPermissionOutcome::Cancelled => "cancelled".to_owned(),
                                    _ => "other".to_owned(),
                                };
                                cx_inner.send_notification(SessionNotification::new(
                                    req.session_id.clone(),
                                    SessionUpdate::AgentMessageChunk(
                                        agent_client_protocol::v1::schema::ContentChunk::new(
                                            ContentBlock::Text(TextContent::new(format!("perm:{verdict}"))),
                                        ),
                                    ),
                                ))?;
                            }
                            "slow_hang" => {
                                while !cancelled_inner.load(std::sync::atomic::Ordering::SeqCst) {
                                    tokio::time::sleep(Duration::from_millis(25)).await;
                                }
                                responder.respond(PromptResponse::new(StopReason::Cancelled))?;
                                return Ok(());
                            }
                            _ => {}
                        }
                        responder.respond(PromptResponse::new(StopReason::EndTurn))?;
                        Ok(())
                    })?;
                    Ok(())
                },
                agent_client_protocol::on_receive_request!(),
            )
            .connect_with(
                ByteStreams::new(writer.compat_write(), reader.compat()),
                async move |_cx| {
                    pending::<()>().await;
                    Ok(())
                },
            )
            .await;
    }

    #[tokio::test]
    async fn acp_persistent_session_permissions_artifacts_and_kill_switch() {
        let tmp = TempDirGuard::new("acp-perm");
        let db = Arc::new(SqliteStore::open(tmp.path().join("ikshaka.db")).expect("sqlite"));
        let vault: Arc<dyn ArtifactVault> = Arc::new(
            FsArtifactVault::open(VaultConfig::new(tmp.path().join("vault"), 16 * 1024 * 1024))
                .expect("vault"),
        );
        let artifact_id = vault
            .store(b"pcap-evidence-payload", ikshaka_core::BusPriority::P1)
            .await
            .expect("store artifact");
        let missing_id = ArtifactId::from_bytes(b"not-stored-in-vault");

        let kill_switch = Arc::new(AtomicKillSwitch::new());
        let gate = Arc::new(PolicyApprovalGate::new(
            SecurityProfile::Strict,
            ProtectedAssets::default(),
            Arc::clone(&kill_switch),
        ));

        let (client_io, agent_io) = tokio::io::duplex(64 * 1024);
        let (agent_read, agent_write) = tokio::io::split(agent_io);
        let agent_task = tokio::spawn(serve_acp_test_agent(agent_read, agent_write, "perm_probe"));
        let (client_read, client_write) = tokio::io::split(client_io);

        let cfg = AcpSessionConfig::new(
            "sess-acp-1",
            AgentTransportMode::LocalSandbox,
            tmp.path().to_path_buf(),
            Arc::clone(&gate),
            Arc::clone(&kill_switch),
            Arc::clone(&vault),
        )
        .expect("cfg")
        .with_audit_store(Arc::clone(&db));

        let session = open_acp_session_with_streams(cfg, client_read, client_write, None)
            .await
            .expect("open persistent session");
        assert_eq!(session.agent_session_id(), "agent-sid-1");

        // ReadOnly tool with AllowOnce option succeeds cleanly under Strict.
        let r1 = session
            .send_prompt("read_probe", std::slice::from_ref(&artifact_id))
            .await
            .expect("read probe");
        assert_eq!(r1, "perm:opt-allow-once");

        // Missing ArtifactId fails closed before dispatching to agent.
        let missing_err = session
            .send_prompt("read_probe", &[missing_id])
            .await
            .expect_err("missing artifact must fail");
        assert!(matches!(missing_err, CoreError::Validation { .. }));

        // Agent offering ONLY AllowAlways is strictly rejected even on ReadOnly tools.
        let r2 = session
            .send_prompt("allow_always_only_probe", &[])
            .await
            .expect("allow_always rejected");
        assert_eq!(r2, "perm:cancelled");

        // Mutating edit under Strict without a ticket is rejected.
        let r3 = session
            .send_prompt("mutate_probe", &[])
            .await
            .expect("mutate without ticket denied");
        assert_eq!(r3, "perm:opt-reject-once");

        // Issue exact-bound human AllowOnce ticket for mutate_probe and authorize on session.
        let now = Utc::now();
        let edit_req = ApprovalRequest::new(
            "acp.mutate.edit_note",
            json!({"path": "/scratch/note.txt", "content": "ok"}),
            "/scratch/note.txt",
            "sess-acp-1",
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
            .expect("issue human ticket");
        session
            .authorize_ticket(ticket)
            .expect("authorize ticket on session");
        let r4 = session
            .send_prompt("mutate_probe", &[])
            .await
            .expect("mutate with exact ticket succeeds");
        assert_eq!(r4, "perm:opt-allow-once");

        // Argument tampering breaks binding and is denied even if another ticket is issued for "ok".
        let ticket2 = gate
            .issue_human_ticket(
                &edit_req,
                ApprovalScope::AllowOnce,
                now + TimeDelta::minutes(5),
                "operator-alice",
            )
            .expect("issue ticket2");
        session.authorize_ticket(ticket2).expect("auth ticket2");
        let r5 = session
            .send_prompt("tamper_probe", &[])
            .await
            .expect("tampered args denied");
        assert_eq!(r5, "perm:opt-reject-once");

        // Balanced profile still blocks HighImpact/uncalibrated mutate unless human-ticketed,
        // and AllowAlways is never selected anywhere.
        gate.set_profile(SecurityProfile::Balanced, "operator-alice")
            .expect("set balanced");
        gate.set_profile(SecurityProfile::Flexible, "operator-alice")
            .expect("set flexible");
        let r6 = session
            .send_prompt("allow_always_only_probe", &[])
            .await
            .expect("flexible still forbids allow_always");
        assert_eq!(r6, "perm:cancelled");

        session.terminate().await.expect("terminate");
        agent_task.abort();
        db.verify_chain().expect("audit chain valid");
    }

    #[tokio::test]
    async fn acp_kill_switch_aborts_in_flight_prompt_immediately() {
        let tmp = TempDirGuard::new("acp-kill");
        let vault: Arc<dyn ArtifactVault> = Arc::new(
            FsArtifactVault::open(VaultConfig::new(tmp.path().join("vault"), 16 * 1024 * 1024))
                .expect("vault"),
        );
        let kill_switch = Arc::new(AtomicKillSwitch::new());
        let gate = Arc::new(PolicyApprovalGate::new(
            SecurityProfile::Strict,
            ProtectedAssets::default(),
            Arc::clone(&kill_switch),
        ));

        let (client_io, agent_io) = tokio::io::duplex(64 * 1024);
        let (agent_read, agent_write) = tokio::io::split(agent_io);
        let agent_task = tokio::spawn(serve_acp_test_agent(agent_read, agent_write, "slow_hang"));
        let (client_read, client_write) = tokio::io::split(client_io);

        let cfg = AcpSessionConfig::new(
            "sess-kill-1",
            AgentTransportMode::LocalSandbox,
            tmp.path().to_path_buf(),
            Arc::clone(&gate),
            Arc::clone(&kill_switch),
            Arc::clone(&vault),
        )
        .expect("cfg")
        .with_prompt_timeout(Duration::from_secs(10));
        let session = open_acp_session_with_streams(cfg, client_read, client_write, None)
            .await
            .expect("open session");

        let ks_clone = Arc::clone(&kill_switch);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            ks_clone.trigger(
                KillTriggerSource::HotkeyCtrlShiftK,
                Some("operator-alice".to_owned()),
                "emergency stop".to_owned(),
            );
        });

        let err = session
            .send_prompt("hang_forever", &[])
            .await
            .expect_err("kill switch must abort in-flight prompt");
        assert!(matches!(err, CoreError::KillSwitchActive));
        agent_task.abort();
    }

    #[tokio::test]
    async fn remote_mtls_acp_transport_enforces_certs_scoped_token_and_sandbox_attestation() {
        let pki = generate_test_mtls_pki();
        let tmp = TempDirGuard::new("remote-mtls");
        let db = Arc::new(SqliteStore::open(tmp.path().join("ikshaka.db")).expect("sqlite"));
        let vault: Arc<dyn ArtifactVault> = Arc::new(
            FsArtifactVault::open(VaultConfig::new(tmp.path().join("vault"), 16 * 1024 * 1024))
                .expect("vault"),
        );
        let kill_switch = Arc::new(AtomicKillSwitch::new());
        let gate = Arc::new(PolicyApprovalGate::new(
            SecurityProfile::Strict,
            ProtectedAssets::default(),
            Arc::clone(&kill_switch),
        ));

        let valid_cred =
            ScopedSessionCredential::issue("remote-sess-1", AgentTransportMode::RemoteSshMtls, 300)
                .expect("issue cred");

        let server_cfg = RemoteMtlsAcpServerConfig {
            client_ca_pem: pki.ca_cert_pem.clone(),
            server_cert_pem: pki.server_cert_pem.clone(),
            server_key_pem: pki.server_key_pem.clone(),
        }
        .build_server_config()
        .expect("server tls config");
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");

        let expected_for_srv = valid_cred.clone();
        let srv_task = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor_c = acceptor.clone();
                let cred_c = expected_for_srv.clone();
                tokio::spawn(async move {
                    if let Ok(tls_stream) =
                        accept_verified_mtls_acp_stream(&acceptor_c, tcp, &cred_c).await
                    {
                        let (r, w) = tokio::io::split(tls_stream);
                        serve_acp_test_agent(r, w, "echo").await;
                    }
                });
            }
        });

        // 1. Rogue untrusted client certificate rejected at TLS handshake.
        let rogue_transport = RemoteAcpAgentTransport::new(
            RemoteAcpBackend::Mtls(RemoteMtlsAcpConfig {
                server_addr: addr,
                server_name: "ikshaka-remote.local".to_owned(),
                ca_cert_pem: pki.ca_cert_pem.clone(),
                client_cert_pem: pki.rogue_client_cert_pem.clone(),
                client_key_pem: pki.rogue_client_key_pem.clone(),
                scoped_credential: valid_cred.clone(),
                connect_timeout: Duration::from_secs(3),
            }),
            tmp.path().to_path_buf(),
            Arc::clone(&gate),
            Arc::clone(&kill_switch),
            Arc::clone(&vault),
        )
        .expect("rogue transport cfg");
        assert!(!rogue_transport.enforces_host_os_sandbox());
        assert!(
            !rogue_transport
                .gateway_attestation()
                .enforces_host_os_sandbox
        );
        let rogue_err = match rogue_transport.open_session("remote-sess-1").await {
            Ok(_) => panic!("untrusted cert must be rejected"),
            Err(e) => e,
        };
        assert!(matches!(
            rogue_err,
            CoreError::PolicyViolation { .. } | CoreError::Transport(_)
        ));

        // 2. Expired or wrong scoped token rejected before ACP session open.
        let expired_cred = ScopedSessionCredential::from_token(
            "remote-sess-1",
            Zeroizing::new("wrong-token".to_owned()),
            AgentTransportMode::RemoteSshMtls,
            Utc::now() - TimeDelta::seconds(30),
        )
        .expect("expired cred");
        let bad_token_transport = RemoteAcpAgentTransport::new(
            RemoteAcpBackend::Mtls(RemoteMtlsAcpConfig {
                server_addr: addr,
                server_name: "ikshaka-remote.local".to_owned(),
                ca_cert_pem: pki.ca_cert_pem.clone(),
                client_cert_pem: pki.client_cert_pem.clone(),
                client_key_pem: pki.client_key_pem.clone(),
                scoped_credential: expired_cred,
                connect_timeout: Duration::from_secs(3),
            }),
            tmp.path().to_path_buf(),
            Arc::clone(&gate),
            Arc::clone(&kill_switch),
            Arc::clone(&vault),
        )
        .expect("bad token cfg")
        .with_audit_store(Arc::clone(&db));
        let token_err = match bad_token_transport.open_session("remote-sess-1").await {
            Ok(_) => panic!("bad token must fail"),
            Err(e) => e,
        };
        assert!(matches!(token_err, CoreError::PolicyViolation { .. }));

        // 3. Valid client cert + valid scoped token succeeds end-to-end across multiple turns.
        let good_transport = RemoteAcpAgentTransport::new(
            RemoteAcpBackend::Mtls(RemoteMtlsAcpConfig {
                server_addr: addr,
                server_name: "ikshaka-remote.local".to_owned(),
                ca_cert_pem: pki.ca_cert_pem,
                client_cert_pem: pki.client_cert_pem,
                client_key_pem: pki.client_key_pem,
                scoped_credential: valid_cred,
                connect_timeout: Duration::from_secs(3),
            }),
            tmp.path().to_path_buf(),
            Arc::clone(&gate),
            Arc::clone(&kill_switch),
            Arc::clone(&vault),
        )
        .expect("good transport")
        .with_audit_store(Arc::clone(&db));
        assert_eq!(good_transport.mode(), AgentTransportMode::RemoteSshMtls);
        assert!(!good_transport.enforces_host_os_sandbox());

        let sess = good_transport
            .open_session("remote-sess-1")
            .await
            .expect("valid remote mTLS ACP session");
        let out = sess
            .send_prompt("hello-remote", &[])
            .await
            .expect("prompt 1");
        assert_eq!(out, "ack:hello-remote");
        let out2 = sess
            .send_prompt("turn-2", &[])
            .await
            .expect("prompt 2 on same persistent session");
        assert_eq!(out2, "ack:turn-2");
        sess.terminate().await.expect("terminate");

        let audit = db.list_audit_entries().expect("audit entries");
        assert!(audit.iter().any(|entry| {
            matches!(
                &entry.payload,
                AuditPayload::Stage2GatewayCall {
                    transport_mode: AgentTransportMode::RemoteSshMtls,
                    host_os_sandboxed: false,
                    ..
                }
            )
        }));
        db.verify_chain().expect("audit chain intact");
        srv_task.abort();
    }

    #[test]
    fn remote_ssh_acp_config_enforces_pinned_host_keys_and_blocks_option_injection() {
        let valid = RemoteSshAcpConfig {
            ssh_binary: PathBuf::from("ssh"),
            user: "soc-agent".to_owned(),
            host: "bastion.example.internal".to_owned(),
            port: 2222,
            identity_file: PathBuf::from("/etc/ikshaka/id_ed25519"),
            known_hosts_file: PathBuf::from("/etc/ikshaka/known_hosts"),
            remote_command: vec!["hermes".to_owned(), "acp".to_owned()],
        };
        let args = valid.build_ssh_args().expect("valid ssh args");
        assert!(args.contains(&"BatchMode=yes".to_owned()));
        assert!(args.contains(&"StrictHostKeyChecking=yes".to_owned()));
        assert!(args.contains(&"UserKnownHostsFile=/etc/ikshaka/known_hosts".to_owned()));
        assert!(args.contains(&"ForwardAgent=no".to_owned()));
        assert!(args.contains(&"ClearAllForwardings=yes".to_owned()));
        assert!(args.contains(&"soc-agent@bastion.example.internal".to_owned()));

        let unpinned = RemoteSshAcpConfig {
            known_hosts_file: PathBuf::from("/dev/null"),
            ..valid.clone()
        };
        assert!(unpinned.build_ssh_args().is_err());

        let injected = RemoteSshAcpConfig {
            host: "-oProxyCommand=evil".to_owned(),
            ..valid
        };
        assert!(injected.build_ssh_args().is_err());
    }

    #[tokio::test]
    async fn acp_setup_surfaces_child_stderr_when_subprocess_exits_early() {
        let tmp = TempDirGuard::new("stderr-diag");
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

        #[cfg(unix)]
        let mut cmd = {
            let mut c = Command::new("/bin/sh");
            c.args([
                "-c",
                "echo 'bwrap: loopback diagnostic failure' >&2; exit 1",
            ]);
            c
        };
        #[cfg(windows)]
        let mut cmd = {
            let mut c = Command::new("cmd.exe");
            c.args([
                "/C",
                "echo bwrap: loopback diagnostic failure 1>&2 & exit /B 1",
            ]);
            c
        };
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd.spawn().expect("spawn failing child");
        let stderr_capture = spawn_stderr_capture(child.stderr.take());
        let (stdout, stdin) = take_child_stdio_pipes(&mut child, "diag-test").expect("pipes");
        let cfg = AcpSessionConfig::new(
            "sess-stderr-diag",
            AgentTransportMode::LocalSandbox,
            tmp.path().to_path_buf(),
            gate,
            kill_switch,
            vault,
        )
        .expect("cfg");

        let err = match open_acp_session_with_byte_streams_inner(
            cfg,
            stdout.compat(),
            stdin.compat_write(),
            Some(child),
            stderr_capture,
        )
        .await
        {
            Ok(_) => panic!("early exiting child must fail ACP setup"),
            Err(e) => e,
        };
        let msg = err.to_string();
        assert!(
            msg.contains("bwrap: loopback diagnostic failure"),
            "expected stderr snippet in setup error, got: {msg}"
        );
    }
}
