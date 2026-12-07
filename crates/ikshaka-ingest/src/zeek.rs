use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::SeekFrom;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use chrono::{DateTime, NaiveDateTime, Utc};
use futures_util::{SinkExt, StreamExt};
use ikshaka_core::{
    ArtifactId, ArtifactVault, BoxFuture, BusMessage, BusPayload, BusPriority, CoreError,
    EntityKind, EntityRef, EventBus, EventEnvelope, NetworkTuple, RedactionState, Severity,
    SourceKind, TelemetrySource,
};
use ikshaka_storage::CursorDedupStore;
use notify::{Event, RecursiveMode, Watcher};
use rustls::ClientConfig;
use serde_json::{Map, Value};
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{Connector, connect_async_tls_with_config};
use tracing::warn;
use url::Url;
use zeroize::Zeroizing;
use zeromq::{Socket, SocketOptions, SocketRecv, SubSocket, ZmqMessage};

use crate::error::IngestError;
use crate::normalize::{
    EntityExtractionInput, NormalizationInput, normalize_event, parse_severity,
    severity_to_bus_priority,
};
use crate::rate_limit::{
    RateDecision, RateLimitConfig, SourceRateLimiter, check_line_bytes,
    emit_telemetry_shed_if_needed,
};
use crate::tls::{
    build_mtls_client_config, build_root_cert_store, ensure_ring_crypto_provider,
    load_certs_from_pem, load_private_key_from_pem,
};

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;
const MAX_DIR_READ_CHUNK: usize = 4 * 1024 * 1024;
const DEFAULT_ZMQ_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Zeek log stream classification inferred from filename, wrapper metadata, or record fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ZeekLogKind {
    Conn,
    Dns,
    Http,
    Ssl,
    Notice,
    Generic,
}

impl ZeekLogKind {
    /// Infers Zeek log kind from a `.log` file path stem (`conn.log`, `dns.log`, etc.).
    pub fn from_path(path: &Path) -> Option<Self> {
        let stem = path.file_stem()?.to_str()?;
        Self::from_name(stem)
    }

    /// Infers Zeek log kind from a Zeek `_path`, topic suffix, or log name.
    pub fn from_name(raw: &str) -> Option<Self> {
        let norm = raw.trim().to_ascii_lowercase();
        let token = norm
            .rsplit(['/', '.'])
            .find(|part| !part.is_empty() && *part != "log")?;
        match token {
            "conn" => Some(Self::Conn),
            "dns" => Some(Self::Dns),
            "http" => Some(Self::Http),
            "ssl" | "tls" => Some(Self::Ssl),
            "notice" => Some(Self::Notice),
            _ => None,
        }
    }
}

/// Transport mode for Zeek JSON log, Cluster WebSocket, or ZeroMQ ingestion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZeekTransport {
    JsonDir(PathBuf),
    WebSocket {
        url: String,
        ca_pem: Option<Vec<u8>>,
        topics: Vec<String>,
    },
    ZeroMq {
        endpoint: String,
        topic: String,
    },
}

/// Client X.509 mTLS identity for authenticated `wss://` Zeek Cluster WebSocket streams.
#[derive(Clone, PartialEq, Eq)]
pub struct ZeekWsClientIdentity {
    pub cert_pem: Vec<u8>,
    pub key_pem: Zeroizing<Vec<u8>>,
}

impl ZeekWsClientIdentity {
    /// Creates a new client mTLS identity wrapping private key bytes in `Zeroizing`.
    pub fn new(cert_pem: Vec<u8>, key_pem: Vec<u8>) -> Self {
        Self {
            cert_pem,
            key_pem: Zeroizing::new(key_pem),
        }
    }
}

impl std::fmt::Debug for ZeekWsClientIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZeekWsClientIdentity")
            .field("cert_pem_len", &self.cert_pem.len())
            .field("key_pem", &"[REDACTED]")
            .finish()
    }
}

/// Configuration for the Zeek ingestion adapter (`LogAscii::use_json = T`, WS, ZMQ).
#[derive(Debug, Clone)]
pub struct ZeekConfig {
    pub transport: ZeekTransport,
    pub source_instance: String,
    pub tenant_scope: String,
    pub max_line_bytes: usize,
    pub host_id: Option<String>,
    pub poll_interval: Duration,
    pub max_buffer_events: usize,
    pub rate_limit: RateLimitConfig,
    pub ws_client_identity: Option<ZeekWsClientIdentity>,
}

impl Default for ZeekConfig {
    fn default() -> Self {
        Self {
            transport: ZeekTransport::JsonDir(PathBuf::from("/var/log/zeek")),
            source_instance: "zeek-01".to_owned(),
            tenant_scope: "default".to_owned(),
            max_line_bytes: 256 * 1024,
            host_id: None,
            poll_interval: Duration::from_millis(100),
            max_buffer_events: 4_096,
            rate_limit: RateLimitConfig::default(),
            ws_client_identity: None,
        }
    }
}

impl ZeekConfig {
    /// Validates Zeek transport configuration (WebSocket URI/TLS, ZeroMQ endpoint, byte & rate caps).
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
        if self.max_buffer_events == 0 {
            return Err(IngestError::Validation {
                field: "max_buffer_events".to_owned(),
                reason: "must be positive".to_owned(),
            });
        }
        self.rate_limit.validate()?;

        match &self.transport {
            ZeekTransport::JsonDir(_) => {
                let _mode = RecursiveMode::NonRecursive;
            }
            ZeekTransport::WebSocket { url, ca_pem, .. } => {
                let uri: tokio_tungstenite::tungstenite::http::Uri =
                    url.parse().map_err(|e| IngestError::Validation {
                        field: "zeek.ws.url".to_owned(),
                        reason: format!("invalid WebSocket URI: {e}"),
                    })?;
                let scheme = uri
                    .scheme_str()
                    .map(str::to_ascii_lowercase)
                    .unwrap_or_default();
                if scheme != "ws" && scheme != "wss" {
                    return Err(IngestError::Validation {
                        field: "zeek.ws.url".to_owned(),
                        reason: "WebSocket scheme must be ws:// or wss://".to_owned(),
                    });
                }
                if uri.host().is_none() {
                    return Err(IngestError::Validation {
                        field: "zeek.ws.url".to_owned(),
                        reason: "WebSocket URI must include a host".to_owned(),
                    });
                }
                if let Some(ca) = ca_pem {
                    let _ = build_root_cert_store(ca)?;
                }
                if let Some(id) = &self.ws_client_identity {
                    let _ = load_certs_from_pem(&id.cert_pem)?;
                    let _ = load_private_key_from_pem(&id.key_pem)?;
                    if scheme == "wss" && ca_pem.is_none() {
                        return Err(IngestError::Validation {
                            field: "zeek.ws.ca_pem".to_owned(),
                            reason: "ca_pem is required when ws_client_identity is configured"
                                .to_owned(),
                        });
                    }
                }
            }
            ZeekTransport::ZeroMq { endpoint, .. } => {
                if !endpoint.starts_with("tcp://") && !endpoint.starts_with("ipc://") {
                    return Err(IngestError::Validation {
                        field: "zeek.zmq.endpoint".to_owned(),
                        reason: "ZeroMQ endpoint must start with tcp:// or ipc://".to_owned(),
                    });
                }
                endpoint
                    .parse::<zeromq::Endpoint>()
                    .map_err(|e| IngestError::Validation {
                        field: "zeek.zmq.endpoint".to_owned(),
                        reason: format!("invalid ZeroMQ endpoint: {e}"),
                    })?;
                let _opts = SocketOptions::default();
            }
        }
        Ok(())
    }
}

struct RuntimeHandle {
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

/// Wire-isolated `TelemetrySource` adapter consuming Zeek JSON, WebSocket, and ZeroMQ feeds.
pub struct ZeekSource {
    config: ZeekConfig,
    buffer: Arc<Mutex<VecDeque<EventEnvelope>>>,
    healthy: Arc<AtomicBool>,
    cursor_store: Option<Arc<CursorDedupStore>>,
    vault: Option<Arc<dyn ArtifactVault>>,
    bus: Option<Arc<dyn EventBus>>,
    rate_limiter: Arc<SourceRateLimiter>,
    buffer_shed: Arc<AtomicU64>,
    rejected_lines: Arc<AtomicU64>,
    runtime: Mutex<Option<RuntimeHandle>>,
}

impl ZeekSource {
    /// Creates a new disconnected `ZeekSource`.
    pub fn new(config: ZeekConfig) -> Self {
        let rate_limiter = SourceRateLimiter::new(config.rate_limit.clone()).unwrap_or_else(|_| {
            SourceRateLimiter::new(RateLimitConfig::default())
                .expect("default RateLimitConfig is valid")
        });
        Self {
            config,
            buffer: Arc::new(Mutex::new(VecDeque::new())),
            healthy: Arc::new(AtomicBool::new(false)),
            cursor_store: None,
            vault: None,
            bus: None,
            rate_limiter: Arc::new(rate_limiter),
            buffer_shed: Arc::new(AtomicU64::new(0)),
            rejected_lines: Arc::new(AtomicU64::new(0)),
            runtime: Mutex::new(None),
        }
    }

    /// Attaches a durable `CursorDedupStore` for per-file `JsonDir` offset resume across restarts.
    pub fn with_cursor_store(mut self, store: Arc<CursorDedupStore>) -> Self {
        self.cursor_store = Some(store);
        self
    }

    /// Attaches an `ArtifactVault` (`FsArtifactVault`) for `raw_ref` blob persistence.
    pub fn with_vault(mut self, vault: Arc<dyn ArtifactVault>) -> Self {
        self.vault = Some(vault);
        self
    }

    /// Attaches an `EventBus` (`PriorityEventBus`) to forward normalized events and shed signals.
    pub fn with_bus(mut self, bus: Arc<dyn EventBus>) -> Self {
        self.bus = Some(bus);
        self
    }

    /// Returns the Zeek adapter configuration.
    pub fn config(&self) -> &ZeekConfig {
        &self.config
    }

    /// Returns the per-source priority rate limiter enforcing `ING-03` backpressure.
    pub fn rate_limiter(&self) -> &Arc<SourceRateLimiter> {
        &self.rate_limiter
    }

    /// Returns total events shed due to rate limiting or buffer saturation.
    pub fn shed_count(&self) -> u64 {
        self.rate_limiter.total_shed() + self.buffer_shed.load(Ordering::Acquire)
    }

    /// Returns total lines/frames rejected due to `max_line_bytes` or invalid JSON payloads.
    pub fn rejected_line_count(&self) -> u64 {
        self.rejected_lines.load(Ordering::Acquire)
    }

    /// Validates configuration, connects/arms the configured transport, and starts ingestion.
    pub async fn start(&self) -> Result<(), IngestError> {
        self.config.validate()?;
        let mut guard = self.runtime.lock().await;
        if guard.is_some() {
            return Err(IngestError::Validation {
                field: "zeek_source".to_owned(),
                reason: "ZeekSource is already running".to_owned(),
            });
        }

        let sink = Arc::new(ZeekIngestSink {
            config: self.config.clone(),
            buffer: Arc::clone(&self.buffer),
            vault: self.vault.clone(),
            bus: self.bus.clone(),
            rate_limiter: Arc::clone(&self.rate_limiter),
            buffer_shed: Arc::clone(&self.buffer_shed),
            rejected_lines: Arc::clone(&self.rejected_lines),
        });
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let task = match &self.config.transport {
            ZeekTransport::JsonDir(dir) => {
                self.start_json_dir(dir.clone(), sink, shutdown_rx).await?
            }
            ZeekTransport::WebSocket {
                url,
                ca_pem,
                topics,
            } => {
                self.start_websocket(
                    url.clone(),
                    ca_pem.clone(),
                    topics.clone(),
                    sink,
                    shutdown_rx,
                )
                .await?
            }
            ZeekTransport::ZeroMq { endpoint, topic } => {
                self.start_zeromq(endpoint.clone(), topic.clone(), sink, shutdown_rx)
                    .await?
            }
        };

        self.healthy.store(true, Ordering::Release);
        *guard = Some(RuntimeHandle { shutdown_tx, task });
        Ok(())
    }

    /// Signals background ingestion to stop and awaits task completion.
    pub async fn stop(&self) {
        self.healthy.store(false, Ordering::Release);
        let handle = self.runtime.lock().await.take();
        if let Some(handle) = handle {
            let _ = handle.shutdown_tx.send(true);
            let _ = handle.task.await;
        }
    }

    async fn start_json_dir(
        &self,
        dir: PathBuf,
        sink: Arc<ZeekIngestSink>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<JoinHandle<()>, IngestError> {
        let meta = tokio::fs::metadata(&dir).await?;
        if !meta.is_dir() {
            return Err(IngestError::Validation {
                field: "zeek.json_dir".to_owned(),
                reason: format!("`{}` is not a directory", dir.display()),
            });
        }

        let (fs_tx, mut fs_rx) = mpsc::unbounded_channel::<notify::Result<Event>>();
        let mut watcher = notify::recommended_watcher(move |res| {
            let _ = fs_tx.send(res);
        })
        .map_err(|e| IngestError::Connector(format!("create notify watcher: {e}")))?;
        watcher
            .watch(&dir, RecursiveMode::NonRecursive)
            .map_err(|e| {
                IngestError::Connector(format!("watch Zeek log dir `{}`: {e}", dir.display()))
            })?;

        let mut tailer = JsonDirTailer::new(
            dir,
            self.config.source_instance.clone(),
            self.config.max_line_bytes,
            self.cursor_store.clone(),
            sink,
        );
        tailer.scan_once().await?;

        let poll_interval = self.config.poll_interval.max(Duration::from_millis(1));
        let healthy = Arc::clone(&self.healthy);
        let handle = tokio::spawn(async move {
            let _watcher_guard = watcher;
            let mut tick = tokio::time::interval(poll_interval);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    maybe_ev = fs_rx.recv() => {
                        match maybe_ev {
                            Some(Ok(_)) => {
                                while fs_rx.try_recv().is_ok() {}
                                if let Err(err) = tailer.scan_once().await {
                                    warn!("Zeek JsonDir scan error: {err}");
                                }
                            }
                            Some(Err(err)) => {
                                warn!("Zeek notify watcher error: {err}");
                            }
                            None => break,
                        }
                    }
                    _ = tick.tick() => {
                        if let Err(err) = tailer.scan_once().await {
                            warn!("Zeek JsonDir periodic scan error: {err}");
                        }
                    }
                }
            }
            healthy.store(false, Ordering::Release);
        });
        Ok(handle)
    }

    async fn start_websocket(
        &self,
        url: String,
        ca_pem: Option<Vec<u8>>,
        topics: Vec<String>,
        sink: Arc<ZeekIngestSink>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<JoinHandle<()>, IngestError> {
        let connector = build_ws_connector(
            &url,
            ca_pem.as_deref(),
            self.config.ws_client_identity.as_ref(),
        )?;
        let max_msg = self.config.max_line_bytes.max(64 * 1024).saturating_mul(2);
        let ws_cfg = WebSocketConfig::default()
            .max_message_size(Some(max_msg))
            .max_frame_size(Some(max_msg));

        let (mut ws_stream, _resp) =
            connect_async_tls_with_config(url.as_str(), Some(ws_cfg), false, connector)
                .await
                .map_err(|e| map_ws_connect_err(&url, e))?;

        if !topics.is_empty() {
            let sub_payload = serde_json::to_string(&topics)
                .map_err(|e| IngestError::Connector(format!("serialize WS topics: {e}")))?;
            ws_stream
                .send(WsMessage::Text(sub_payload.into()))
                .await
                .map_err(|e| {
                    IngestError::Connector(format!("send Zeek WS topic subscription: {e}"))
                })?;
        }

        let healthy = Arc::clone(&self.healthy);
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            let _ = ws_stream.close(None).await;
                            break;
                        }
                    }
                    frame = ws_stream.next() => {
                        match frame {
                            Some(Ok(WsMessage::Text(text))) => {
                                sink.ingest_frame(text.as_bytes(), None).await;
                            }
                            Some(Ok(WsMessage::Binary(bin))) => {
                                sink.ingest_frame(&bin, None).await;
                            }
                            Some(Ok(WsMessage::Ping(payload))) => {
                                let _ = ws_stream.send(WsMessage::Pong(payload)).await;
                            }
                            Some(Ok(WsMessage::Pong(_) | WsMessage::Frame(_))) => {}
                            Some(Ok(WsMessage::Close(_))) | None => break,
                            Some(Err(err)) => {
                                warn!("Zeek WebSocket stream error: {err}");
                                break;
                            }
                        }
                    }
                }
            }
            healthy.store(false, Ordering::Release);
        });
        Ok(handle)
    }

    async fn start_zeromq(
        &self,
        endpoint: String,
        topic: String,
        sink: Arc<ZeekIngestSink>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<JoinHandle<()>, IngestError> {
        let mut opts = SocketOptions::default();
        opts.connect_timeout(DEFAULT_ZMQ_CONNECT_TIMEOUT);
        let mut sub_sock = SubSocket::with_options(opts);
        sub_sock
            .subscribe(&topic)
            .await
            .map_err(|e| IngestError::Connector(format!("ZeroMQ subscribe `{topic}`: {e}")))?;
        sub_sock
            .connect(&endpoint)
            .await
            .map_err(|e| IngestError::Connector(format!("ZeroMQ connect `{endpoint}`: {e}")))?;

        let healthy = Arc::clone(&self.healthy);
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    msg_res = sub_sock.recv() => {
                        match msg_res {
                            Ok(msg) => {
                                if let Some((payload, hint)) = extract_zmq_payload(&msg, &topic) {
                                    sink.ingest_frame(payload, hint).await;
                                } else {
                                    sink.rejected_lines.fetch_add(1, Ordering::Release);
                                }
                            }
                            Err(err) => {
                                warn!("Zeek ZeroMQ recv error: {err}");
                                break;
                            }
                        }
                    }
                }
            }
            healthy.store(false, Ordering::Release);
        });
        Ok(handle)
    }
}

impl Drop for ZeekSource {
    fn drop(&mut self) {
        self.healthy.store(false, Ordering::Release);
        if let Ok(mut guard) = self.runtime.try_lock()
            && let Some(handle) = guard.take()
        {
            let _ = handle.shutdown_tx.send(true);
            handle.task.abort();
        }
    }
}

impl TelemetrySource for ZeekSource {
    fn source_kind(&self) -> SourceKind {
        SourceKind::Zeek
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
            if !guard.is_empty() {
                let count = max_events.min(guard.len());
                return Ok(guard.drain(..count).collect());
            }
            if !self.healthy.load(Ordering::Acquire) {
                return Err(CoreError::BackendUnavailable(
                    "Zeek ingestion stream is not connected".to_owned(),
                ));
            }
            Ok(Vec::new())
        })
    }

    fn health_status(&self) -> BoxFuture<'_, Result<bool, CoreError>> {
        Box::pin(async move { Ok(self.healthy.load(Ordering::Acquire)) })
    }
}

struct ZeekIngestSink {
    config: ZeekConfig,
    buffer: Arc<Mutex<VecDeque<EventEnvelope>>>,
    vault: Option<Arc<dyn ArtifactVault>>,
    bus: Option<Arc<dyn EventBus>>,
    rate_limiter: Arc<SourceRateLimiter>,
    buffer_shed: Arc<AtomicU64>,
    rejected_lines: Arc<AtomicU64>,
}

impl ZeekIngestSink {
    async fn ingest_frame(&self, raw: &[u8], log_hint: Option<ZeekLogKind>) {
        if check_line_bytes(raw.len(), self.config.max_line_bytes).is_err() {
            self.rejected_lines.fetch_add(1, Ordering::Release);
            warn!(
                len = raw.len(),
                max = self.config.max_line_bytes,
                "Zeek payload exceeded max_line_bytes"
            );
            return;
        }
        let Ok(text) = std::str::from_utf8(raw) else {
            self.rejected_lines.fetch_add(1, Ordering::Release);
            warn!("Zeek payload is not valid UTF-8");
            return;
        };
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return;
        }

        match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::Array(items)) => {
                for item in items {
                    let item_bytes = serde_json::to_vec(&item).unwrap_or_default();
                    self.ingest_value(item, &item_bytes, log_hint).await;
                }
            }
            Ok(val) => {
                self.ingest_value(val, trimmed.as_bytes(), log_hint).await;
            }
            Err(_) if trimmed.contains('\n') => {
                for line in trimmed.lines() {
                    let line_trimmed = line.trim();
                    if line_trimmed.is_empty() {
                        continue;
                    }
                    self.ingest_single_line(line_trimmed, log_hint).await;
                }
            }
            Err(err) => {
                self.rejected_lines.fetch_add(1, Ordering::Release);
                warn!("invalid Zeek JSON payload: {err}");
            }
        }
    }

    async fn ingest_single_line(&self, line: &str, log_hint: Option<ZeekLogKind>) {
        if check_line_bytes(line.len(), self.config.max_line_bytes).is_err() {
            self.rejected_lines.fetch_add(1, Ordering::Release);
            return;
        }
        match serde_json::from_str::<Value>(line) {
            Ok(val) => self.ingest_value(val, line.as_bytes(), log_hint).await,
            Err(err) => {
                self.rejected_lines.fetch_add(1, Ordering::Release);
                warn!("invalid Zeek JSON line: {err}");
            }
        }
    }

    async fn ingest_value(&self, val: Value, raw_bytes: &[u8], log_hint: Option<ZeekLogKind>) {
        let Some(unwrapped) = (match unwrap_zeek_object(&val, log_hint) {
            Ok(Some(res)) => Some(res),
            Ok(None) => return,
            Err(err) => {
                self.rejected_lines.fetch_add(1, Ordering::Release);
                warn!("Zeek record rejected: {err}");
                None
            }
        }) else {
            return;
        };

        let ingest_ts = Utc::now();
        let norm_input =
            match build_normalization_input(unwrapped.obj, unwrapped.hint, &self.config, ingest_ts)
            {
                Ok(input) => input,
                Err(err) => {
                    self.rejected_lines.fetch_add(1, Ordering::Release);
                    warn!("Zeek normalization failed: {err}");
                    return;
                }
            };

        let priority = severity_to_bus_priority(norm_input.severity);
        match self
            .rate_limiter
            .admit_with_priority(&self.config.source_instance, priority, 1)
        {
            RateDecision::Allowed { .. } | RateDecision::P0BypassAllowed { .. } => {}
            RateDecision::Throttled { shed_count, .. } => {
                if let Some(bus) = &self.bus
                    && (shed_count == 1 || shed_count.is_multiple_of(64))
                {
                    let _ = emit_telemetry_shed_if_needed(
                        bus.as_ref(),
                        1,
                        "zeek_rate_limit_backpressure",
                    )
                    .await;
                }
                return;
            }
        }

        let mut norm_input = norm_input;
        if let Some(vault) = &self.vault {
            match vault.store(raw_bytes, priority).await {
                Ok(artifact_id) => norm_input.raw_ref = Some(artifact_id),
                Err(err) => {
                    warn!("failed storing Zeek raw artifact in vault: {err}");
                }
            }
        }

        let envelope = match normalize_event(norm_input) {
            Ok(env) => env,
            Err(err) => {
                self.rejected_lines.fetch_add(1, Ordering::Release);
                warn!("failed sealing Zeek EventEnvelope: {err}");
                return;
            }
        };

        let accepted = {
            let mut guard = self.buffer.lock().await;
            if guard.len() >= self.config.max_buffer_events {
                if priority == BusPriority::P0 {
                    if let Some(pos) = guard
                        .iter()
                        .position(|e| severity_to_bus_priority(e.severity) != BusPriority::P0)
                    {
                        guard.remove(pos);
                        self.buffer_shed.fetch_add(1, Ordering::Release);
                        guard.push_back(envelope.clone());
                        true
                    } else {
                        // All queued events are P0; preserve P0 delivery by expanding only when full of P0.
                        guard.push_back(envelope.clone());
                        true
                    }
                } else {
                    let total = self.buffer_shed.fetch_add(1, Ordering::Release) + 1;
                    if let Some(bus) = &self.bus
                        && (total == 1 || total.is_multiple_of(64))
                    {
                        let _ = emit_telemetry_shed_if_needed(
                            bus.as_ref(),
                            1,
                            "zeek_buffer_backpressure",
                        )
                        .await;
                    }
                    false
                }
            } else {
                guard.push_back(envelope.clone());
                true
            }
        };

        if accepted && let Some(bus) = &self.bus {
            let msg = BusMessage::new(priority, BusPayload::Event(Box::new(envelope)));
            if let Err(err) = bus.publish(msg).await {
                warn!("failed publishing Zeek event to EventBus: {err}");
            }
        }
    }
}

struct FileTailState {
    generation: u64,
    offset: u64,
    #[cfg(unix)]
    inode: Option<u64>,
    head_fingerprint: Option<u64>,
    skip_until_newline: bool,
}

struct JsonDirTailer {
    dir: PathBuf,
    source_instance: String,
    max_line_bytes: usize,
    cursor_store: Option<Arc<CursorDedupStore>>,
    sink: Arc<ZeekIngestSink>,
    states: HashMap<PathBuf, FileTailState>,
}

impl JsonDirTailer {
    fn new(
        dir: PathBuf,
        source_instance: String,
        max_line_bytes: usize,
        cursor_store: Option<Arc<CursorDedupStore>>,
        sink: Arc<ZeekIngestSink>,
    ) -> Self {
        Self {
            dir,
            source_instance,
            max_line_bytes,
            cursor_store,
            sink,
            states: HashMap::new(),
        }
    }

    async fn scan_once(&mut self) -> Result<(), IngestError> {
        let mut entries = tokio::fs::read_dir(&self.dir).await?;
        let mut files = Vec::new();
        while let Some(entry) = entries.next_entry().await? {
            let path = entry.path();
            if is_eligible_zeek_log(&path) {
                files.push(path);
            }
        }
        files.sort();

        for path in files {
            if let Err(err) = self.tail_file(&path).await {
                warn!("tail Zeek log `{}` failed: {err}", path.display());
            }
        }
        Ok(())
    }

    async fn tail_file(&mut self, path: &Path) -> Result<(), IngestError> {
        // Open once and read fstat + header + content from the same fd so rename rotation cannot TOCTOU.
        let mut file = match tokio::fs::File::open(path).await {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        let meta = file.metadata().await?;
        if !meta.is_file() {
            return Ok(());
        }

        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown.log")
            .to_owned();
        let file_len = meta.len();
        #[cfg(unix)]
        let current_inode = {
            use std::os::unix::fs::MetadataExt;
            Some(meta.ino())
        };

        if !self.states.contains_key(path) {
            let init_state = self.load_initial_state(&file_name, file_len)?;
            self.states.insert(path.to_path_buf(), init_state);
        }

        let current_head = if file_len > 0 {
            read_first_line_fingerprint_from_file(&mut file).await?
        } else {
            None
        };

        let state = self.states.get_mut(path).expect("state initialized above");
        let mut rotated = file_len < state.offset;
        #[cfg(unix)]
        if let (Some(prev), Some(curr)) = (state.inode, current_inode)
            && prev != curr
        {
            rotated = true;
        }
        if !rotated
            && state.offset > 0
            && let (Some(prev_head), Some(curr_head)) = (state.head_fingerprint, current_head)
            && prev_head != curr_head
        {
            rotated = true;
        }

        if rotated {
            state.generation = state.generation.saturating_add(1);
            state.offset = 0;
            state.head_fingerprint = None;
            state.skip_until_newline = false;
            #[cfg(unix)]
            {
                state.inode = current_inode;
            }
            if let Some(store) = &self.cursor_store {
                let gen_key = cursor_gen_key(&self.source_instance, &file_name);
                store.advance_cursor(&gen_key, state.generation)?;
                #[cfg(unix)]
                if let Some(ino) = current_inode {
                    let ino_key =
                        cursor_ino_key(&self.source_instance, &file_name, state.generation);
                    if store.get_cursor(&ino_key)?.is_none() {
                        store.advance_cursor(&ino_key, ino)?;
                    }
                }
            }
        } else {
            #[cfg(unix)]
            if state.inode.is_none() {
                state.inode = current_inode;
                if let (Some(store), Some(ino)) = (&self.cursor_store, current_inode) {
                    let ino_key =
                        cursor_ino_key(&self.source_instance, &file_name, state.generation);
                    if store.get_cursor(&ino_key)?.is_none() {
                        store.advance_cursor(&ino_key, ino)?;
                    }
                }
            }
        }

        if file_len == state.offset {
            return Ok(());
        }

        let log_hint = ZeekLogKind::from_path(path);
        file.seek(SeekFrom::Start(state.offset)).await?;

        let mut buf = Vec::new();
        loop {
            buf.clear();
            let mut take = (&mut file).take(MAX_DIR_READ_CHUNK as u64);
            let n = take.read_to_end(&mut buf).await?;
            if n == 0 {
                break;
            }

            if let Some(last_nl) = buf.iter().rposition(|&b| b == b'\n') {
                let complete = &buf[..=last_nl];
                let mut is_first = true;
                for raw_line in complete.split(|&b| b == b'\n') {
                    // `complete` ends in `\n`, so trailing empty slice after final `\n` is skipped.
                    if is_first {
                        is_first = false;
                        if state.skip_until_newline {
                            state.skip_until_newline = false;
                            continue;
                        }
                    }
                    let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
                    if !line.is_empty() {
                        self.sink.ingest_frame(line, log_hint).await;
                    }
                }
                state.offset = state.offset.saturating_add(complete.len() as u64);

                if state.head_fingerprint.is_none()
                    && let Some(fp) = read_first_line_fingerprint_from_file(&mut file).await?
                {
                    state.head_fingerprint = Some(fp);
                    if let Some(store) = &self.cursor_store {
                        let hk =
                            cursor_head_key(&self.source_instance, &file_name, state.generation);
                        if store.get_cursor(&hk)?.is_none() {
                            store.advance_cursor(&hk, fp)?;
                        }
                    }
                }
                file.seek(SeekFrom::Start(state.offset)).await?;
                if let Some(store) = &self.cursor_store {
                    let ok = cursor_off_key(&self.source_instance, &file_name, state.generation);
                    store.advance_cursor(&ok, state.offset)?;
                }

                if n < MAX_DIR_READ_CHUNK {
                    break;
                }
            } else {
                // No newline yet: hold partial line up to `max_line_bytes`, or discard oversized runaway line.
                if !state.skip_until_newline && buf.len() > self.max_line_bytes {
                    self.sink.rejected_lines.fetch_add(1, Ordering::Release);
                    state.skip_until_newline = true;
                    state.offset = state.offset.saturating_add(buf.len() as u64);
                    if let Some(store) = &self.cursor_store {
                        let ok =
                            cursor_off_key(&self.source_instance, &file_name, state.generation);
                        store.advance_cursor(&ok, state.offset)?;
                    }
                } else if state.skip_until_newline {
                    state.offset = state.offset.saturating_add(buf.len() as u64);
                    if let Some(store) = &self.cursor_store {
                        let ok =
                            cursor_off_key(&self.source_instance, &file_name, state.generation);
                        store.advance_cursor(&ok, state.offset)?;
                    }
                }
                break;
            }
        }

        Ok(())
    }

    fn load_initial_state(
        &self,
        file_name: &str,
        _file_len: u64,
    ) -> Result<FileTailState, IngestError> {
        let Some(store) = &self.cursor_store else {
            return Ok(FileTailState {
                generation: 0,
                offset: 0,
                #[cfg(unix)]
                inode: None,
                head_fingerprint: None,
                skip_until_newline: false,
            });
        };

        let gen_key = cursor_gen_key(&self.source_instance, file_name);
        let generation = store.get_cursor(&gen_key)?.unwrap_or(0);
        let off_key = cursor_off_key(&self.source_instance, file_name, generation);
        let offset = store.get_cursor(&off_key)?.unwrap_or(0);
        let head_key = cursor_head_key(&self.source_instance, file_name, generation);
        let head_fingerprint = store.get_cursor(&head_key)?;
        #[cfg(unix)]
        let inode = store.get_cursor(&cursor_ino_key(
            &self.source_instance,
            file_name,
            generation,
        ))?;

        Ok(FileTailState {
            generation,
            offset,
            #[cfg(unix)]
            inode,
            head_fingerprint,
            skip_until_newline: false,
        })
    }
}

fn cursor_gen_key(instance: &str, file_name: &str) -> String {
    format!("zeek:{instance}:{file_name}:gen")
}

fn cursor_off_key(instance: &str, file_name: &str, generation: u64) -> String {
    format!("zeek:{instance}:{file_name}:g{generation}:off")
}

fn cursor_head_key(instance: &str, file_name: &str, generation: u64) -> String {
    format!("zeek:{instance}:{file_name}:g{generation}:head")
}

#[cfg(unix)]
fn cursor_ino_key(instance: &str, file_name: &str, generation: u64) -> String {
    format!("zeek:{instance}:{file_name}:g{generation}:ino")
}

async fn read_first_line_fingerprint_from_file(
    file: &mut tokio::fs::File,
) -> Result<Option<u64>, IngestError> {
    file.seek(SeekFrom::Start(0)).await?;
    let mut sample = [0u8; 128];
    let n = file.read(&mut sample).await?;
    if n == 0 {
        return Ok(None);
    }
    let slice = &sample[..n];
    let end = slice.iter().position(|&b| b == b'\n').map_or(n, |p| p + 1);
    let mut hash = FNV_OFFSET_BASIS;
    for &byte in &slice[..end] {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    Ok(Some(hash.max(1)))
}

fn is_eligible_zeek_log(path: &Path) -> bool {
    if path.extension().and_then(|e| e.to_str()) != Some("log") {
        return false;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    !matches!(
        name,
        "packet_filter.log"
            | "loaded_scripts.log"
            | "capture_loss.log"
            | "stats.log"
            | "reporter.log"
            | "telemetry.log"
            | "stderr.log"
            | "stdout.log"
    )
}

fn build_ws_connector(
    url: &str,
    ca_pem: Option<&[u8]>,
    identity: Option<&ZeekWsClientIdentity>,
) -> Result<Option<Connector>, IngestError> {
    ensure_ring_crypto_provider();
    let parsed_scheme = url
        .split_once("://")
        .map(|(s, _)| s.to_ascii_lowercase())
        .unwrap_or_default();
    if parsed_scheme == "ws" {
        return Ok(Some(Connector::Plain));
    }

    match (ca_pem, identity) {
        (Some(ca), Some(id)) => {
            let cfg = build_mtls_client_config(&id.cert_pem, &id.key_pem, ca)?;
            Ok(Some(Connector::Rustls(cfg)))
        }
        (Some(ca), None) => {
            let provider = ensure_ring_crypto_provider();
            let roots = build_root_cert_store(ca)?;
            let cfg = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| IngestError::Tls(format!("protocol versions: {e}")))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            Ok(Some(Connector::Rustls(Arc::new(cfg))))
        }
        (None, Some(_)) => Err(IngestError::Validation {
            field: "zeek.ws.ca_pem".to_owned(),
            reason: "ca_pem is required when ws_client_identity is configured".to_owned(),
        }),
        (None, None) => Ok(None),
    }
}

fn map_ws_connect_err(url: &str, err: tokio_tungstenite::tungstenite::Error) -> IngestError {
    if url.to_ascii_lowercase().starts_with("wss://") {
        IngestError::Tls(format!("wss WebSocket handshake failed: {err}"))
    } else {
        IngestError::Connector(format!("Zeek WebSocket connect failed: {err}"))
    }
}

fn extract_zmq_payload<'a>(
    msg: &'a ZmqMessage,
    subscribed_topic: &str,
) -> Option<(&'a [u8], Option<ZeekLogKind>)> {
    if msg.is_empty() {
        return None;
    }
    if msg.len() >= 2 {
        let topic_bytes = msg.get(0)?.as_ref();
        let topic_hint = std::str::from_utf8(topic_bytes)
            .ok()
            .and_then(ZeekLogKind::from_name);
        let payload = msg.get(msg.len() - 1)?.as_ref();
        return Some((payload, topic_hint));
    }

    let raw = msg.get(0)?.as_ref();
    let trimmed_start = trim_leading_ws(raw);
    if trimmed_start.starts_with(b"{") || trimmed_start.starts_with(b"[") {
        return Some((trimmed_start, ZeekLogKind::from_name(subscribed_topic)));
    }

    if !subscribed_topic.is_empty()
        && let Some(rest) = raw.strip_prefix(subscribed_topic.as_bytes())
    {
        let payload = trim_leading_ws(rest.strip_prefix(b":").unwrap_or(rest));
        return Some((payload, ZeekLogKind::from_name(subscribed_topic)));
    }

    if let Some(json_start) = raw.iter().position(|&b| b == b'{') {
        let prefix = std::str::from_utf8(&raw[..json_start]).ok();
        let hint = prefix.and_then(ZeekLogKind::from_name);
        return Some((&raw[json_start..], hint));
    }
    None
}

fn trim_leading_ws(mut bytes: &[u8]) -> &[u8] {
    while let Some((first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// Parses a single Zeek JSON record (`conn.log`, `dns.log`, `http.log`, `ssl.log`, `notice.log`)
/// into a canonical, integrity-sealed `EventEnvelope` v1 (`SourceKind::Zeek`).
pub fn parse_zeek_json_line(
    line: &str,
    log_hint: Option<ZeekLogKind>,
    config: &ZeekConfig,
    ingest_ts: DateTime<Utc>,
    raw_ref: Option<ArtifactId>,
) -> Result<EventEnvelope, IngestError> {
    check_line_bytes(line.len(), config.max_line_bytes)?;
    let val: Value = serde_json::from_str(line.trim())
        .map_err(|e| IngestError::Connector(format!("invalid Zeek JSON: {e}")))?;
    let Some(unwrapped) = unwrap_zeek_object(&val, log_hint)? else {
        return Err(IngestError::Connector(
            "Zeek control ack frame is not a telemetry record".to_owned(),
        ));
    };
    let mut input = build_normalization_input(unwrapped.obj, unwrapped.hint, config, ingest_ts)?;
    input.raw_ref = raw_ref;
    normalize_event(input)
}

struct UnwrappedZeekRecord<'a> {
    obj: &'a Map<String, Value>,
    hint: Option<ZeekLogKind>,
}

fn unwrap_zeek_object(
    val: &Value,
    hint: Option<ZeekLogKind>,
) -> Result<Option<UnwrappedZeekRecord<'_>>, IngestError> {
    let Value::Object(map) = val else {
        return Err(IngestError::Connector(
            "Zeek payload must be a JSON object".to_owned(),
        ));
    };

    if map.get("type").and_then(Value::as_str) == Some("ack") && !map.contains_key("ts") {
        return Ok(None);
    }

    let wrapper_hint = hint
        .or_else(|| string_field(map, "_path").and_then(|s| ZeekLogKind::from_name(&s)))
        .or_else(|| string_field(map, "log_type").and_then(|s| ZeekLogKind::from_name(&s)))
        .or_else(|| string_field(map, "stream").and_then(|s| ZeekLogKind::from_name(&s)))
        .or_else(|| string_field(map, "topic").and_then(|s| ZeekLogKind::from_name(&s)));

    if map.contains_key("ts") {
        return Ok(Some(UnwrappedZeekRecord {
            obj: map,
            hint: wrapper_hint,
        }));
    }

    for key in ["data", "record", "event"] {
        if let Some(Value::Object(inner)) = map.get(key) {
            let inner_hint = wrapper_hint
                .or_else(|| string_field(inner, "_path").and_then(|s| ZeekLogKind::from_name(&s)))
                .or_else(|| {
                    string_field(inner, "log_type").and_then(|s| ZeekLogKind::from_name(&s))
                });
            return Ok(Some(UnwrappedZeekRecord {
                obj: inner,
                hint: inner_hint,
            }));
        }
    }

    Ok(Some(UnwrappedZeekRecord {
        obj: map,
        hint: wrapper_hint,
    }))
}

fn build_normalization_input(
    obj: &Map<String, Value>,
    hint: Option<ZeekLogKind>,
    config: &ZeekConfig,
    ingest_ts: DateTime<Utc>,
) -> Result<NormalizationInput, IngestError> {
    let log_kind = infer_zeek_log_kind(obj, hint);
    let ts_val = obj
        .get("ts")
        .ok_or_else(|| IngestError::Connector("Zeek JSON record missing `ts` field".to_owned()))?;
    let source_ts = parse_zeek_timestamp(ts_val)?;

    let (network_tuple, mut extra_entities) = extract_zeek_network(obj, log_kind);
    let mut domains = Vec::new();
    let mut rule_ids = Vec::new();

    match log_kind {
        ZeekLogKind::Conn => {}
        ZeekLogKind::Dns => extract_dns_fields(obj, &mut extra_entities),
        ZeekLogKind::Http => extract_http_fields(obj, &mut extra_entities, &mut domains),
        ZeekLogKind::Ssl => extract_ssl_fields(obj, &mut extra_entities),
        ZeekLogKind::Notice => extract_notice_fields(obj, &mut extra_entities, &mut rule_ids),
        ZeekLogKind::Generic => {
            extract_dns_fields(obj, &mut extra_entities);
            extract_http_fields(obj, &mut extra_entities, &mut domains);
            extract_ssl_fields(obj, &mut extra_entities);
            extract_notice_fields(obj, &mut extra_entities, &mut rule_ids);
        }
    }

    let severity = resolve_zeek_severity(obj, log_kind);
    let confidence = extract_zeek_confidence(obj, log_kind);
    let mitre_tactics = extract_mitre_fields(obj);

    let host_id = string_field(obj, "host_id")
        .or_else(|| string_field(obj, "sensor"))
        .or_else(|| string_field(obj, "node"))
        .or_else(|| string_field(obj, "_node"))
        .or_else(|| string_field(obj, "peer"))
        .or_else(|| config.host_id.clone());

    let trace_id = string_field(obj, "trace_id");
    let span_id = string_field(obj, "span_id");

    Ok(NormalizationInput {
        ingest_ts,
        source_ts,
        source_kind: SourceKind::Zeek,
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

fn infer_zeek_log_kind(obj: &Map<String, Value>, hint: Option<ZeekLogKind>) -> ZeekLogKind {
    if let Some(kind) = hint {
        return kind;
    }
    if obj.contains_key("note") || (obj.contains_key("msg") && obj.contains_key("actions")) {
        return ZeekLogKind::Notice;
    }
    if obj.contains_key("query") || obj.contains_key("qtype_name") || obj.contains_key("answers") {
        return ZeekLogKind::Dns;
    }
    if obj.contains_key("uri")
        || obj.contains_key("method")
        || obj.contains_key("user_agent")
        || obj.contains_key("status_code")
    {
        return ZeekLogKind::Http;
    }
    if obj.contains_key("server_name")
        || obj.contains_key("ja3")
        || obj.contains_key("ja3s")
        || obj.contains_key("cipher")
    {
        return ZeekLogKind::Ssl;
    }
    if obj.contains_key("conn_state")
        || obj.contains_key("orig_bytes")
        || obj.contains_key("resp_bytes")
        || obj.contains_key("duration")
    {
        return ZeekLogKind::Conn;
    }
    ZeekLogKind::Generic
}

fn parse_zeek_timestamp(val: &Value) -> Result<DateTime<Utc>, IngestError> {
    match val {
        Value::Number(num) => {
            if let Some(secs) = num.as_i64() {
                return DateTime::from_timestamp(secs, 0).ok_or_else(|| {
                    IngestError::Connector(format!("out-of-range Zeek epoch `{secs}`"))
                });
            }
            let ts = num.as_f64().ok_or_else(|| {
                IngestError::Connector("invalid numeric Zeek `ts` timestamp".to_owned())
            })?;
            epoch_f64_to_utc(ts)
        }
        Value::String(raw) => {
            let s = raw.trim();
            if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
                return Ok(dt.with_timezone(&Utc));
            }
            for fmt in ["%Y-%m-%dT%H:%M:%S%.f%z", "%Y-%m-%dT%H:%M:%S%z"] {
                if let Ok(dt) = DateTime::parse_from_str(s, fmt) {
                    return Ok(dt.with_timezone(&Utc));
                }
            }
            for fmt in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S"] {
                if let Ok(ndt) = NaiveDateTime::parse_from_str(s, fmt) {
                    return Ok(ndt.and_utc());
                }
            }
            if let Ok(ts) = s.parse::<f64>() {
                return epoch_f64_to_utc(ts);
            }
            Err(IngestError::Connector(format!(
                "unrecognized Zeek `ts` format `{s}`"
            )))
        }
        _ => Err(IngestError::Connector(
            "Zeek `ts` must be epoch number or ISO8601 string".to_owned(),
        )),
    }
}

fn epoch_f64_to_utc(ts: f64) -> Result<DateTime<Utc>, IngestError> {
    if !ts.is_finite() {
        return Err(IngestError::Connector(
            "non-finite Zeek `ts` timestamp".to_owned(),
        ));
    }
    let trunc = ts.trunc();
    if trunc < (i64::MIN as f64) || trunc > (i64::MAX as f64) {
        return Err(IngestError::Connector(format!(
            "out-of-range Zeek float epoch `{ts}`"
        )));
    }
    let mut secs = trunc as i64;
    let mut frac = ts - trunc;
    if frac < 0.0 {
        secs = secs
            .checked_sub(1)
            .ok_or_else(|| IngestError::Connector("Zeek timestamp underflow".to_owned()))?;
        frac += 1.0;
    }
    let mut nanos = (frac * 1_000_000_000.0).round() as u32;
    if nanos >= 1_000_000_000 {
        secs = secs
            .checked_add(1)
            .ok_or_else(|| IngestError::Connector("Zeek timestamp overflow".to_owned()))?;
        nanos -= 1_000_000_000;
    }
    DateTime::from_timestamp(secs, nanos)
        .ok_or_else(|| IngestError::Connector(format!("out-of-range Zeek timestamp `{ts}`")))
}

fn lookup_zeek_field<'a>(obj: &'a Map<String, Value>, dotted: &str) -> Option<&'a Value> {
    if let Some(exact) = obj.get(dotted) {
        return Some(exact);
    }
    let mut current_map = obj;
    let mut remaining = dotted;
    while let Some((head, tail)) = remaining.split_once('.') {
        let Value::Object(next) = current_map.get(head)? else {
            return None;
        };
        if let Some(exact) = next.get(tail) {
            return Some(exact);
        }
        current_map = next;
        remaining = tail;
    }
    current_map.get(remaining)
}

fn string_field(obj: &Map<String, Value>, key: &str) -> Option<String> {
    let val = lookup_zeek_field(obj, key)?;
    let s = match val {
        Value::String(s) => s.trim().to_owned(),
        Value::Number(n) => n.to_string(),
        _ => return None,
    };
    if s.is_empty() || s == "-" {
        None
    } else {
        Some(s)
    }
}

fn u16_field(obj: &Map<String, Value>, key: &str) -> Option<u16> {
    match lookup_zeek_field(obj, key)? {
        Value::Number(n) => n.as_u64().and_then(|v| u16::try_from(v).ok()),
        Value::String(s) => s.trim().parse::<u16>().ok(),
        _ => None,
    }
}

fn extract_zeek_network(
    obj: &Map<String, Value>,
    log_kind: ZeekLogKind,
) -> (Option<NetworkTuple>, Vec<EntityRef>) {
    let mut extra_entities = Vec::new();

    let src_ip = string_field(obj, "id.orig_h")
        .or_else(|| string_field(obj, "orig_h"))
        .or_else(|| string_field(obj, "src"))
        .and_then(|s| s.parse::<IpAddr>().ok());
    let dst_ip = string_field(obj, "id.resp_h")
        .or_else(|| string_field(obj, "resp_h"))
        .or_else(|| string_field(obj, "dst"))
        .and_then(|s| s.parse::<IpAddr>().ok());

    let src_port = u16_field(obj, "id.orig_p")
        .or_else(|| u16_field(obj, "orig_p"))
        .or_else(|| u16_field(obj, "src_p"))
        .unwrap_or(0);
    let dst_port = u16_field(obj, "id.resp_p")
        .or_else(|| u16_field(obj, "resp_p"))
        .or_else(|| u16_field(obj, "dst_p"))
        .or_else(|| u16_field(obj, "p"))
        .unwrap_or(0);

    let proto = string_field(obj, "proto")
        .map(|p| p.to_ascii_lowercase())
        .unwrap_or_else(|| match log_kind {
            ZeekLogKind::Http | ZeekLogKind::Ssl => "tcp".to_owned(),
            _ => "unknown".to_owned(),
        });
    let flow_id = string_field(obj, "uid").or_else(|| string_field(obj, "fuid"));

    let tuple = match (src_ip, dst_ip) {
        (Some(src), Some(dst)) => Some(NetworkTuple {
            src_ip: src,
            src_port,
            dst_ip: dst,
            dst_port,
            proto,
            flow_id,
        }),
        (Some(ip), None) | (None, Some(ip)) => {
            if !ip.is_unspecified() {
                let s = ip.to_string();
                extra_entities.push(EntityRef {
                    kind: EntityKind::Ip,
                    id: s.clone(),
                    label: s,
                    attributes: BTreeMap::new(),
                });
            }
            None
        }
        (None, None) => None,
    };

    for field in ["src", "dst"] {
        if let Some(raw) = string_field(obj, field)
            && let Ok(ip) = raw.parse::<IpAddr>()
            && !ip.is_unspecified()
        {
            let s = ip.to_string();
            extra_entities.push(EntityRef {
                kind: EntityKind::Ip,
                id: s.clone(),
                label: s,
                attributes: BTreeMap::new(),
            });
        }
    }

    (tuple, extra_entities)
}

fn extract_dns_fields(obj: &Map<String, Value>, extra_entities: &mut Vec<EntityRef>) {
    let mut answers = Vec::new();
    if let Some(ans_val) = obj.get("answers") {
        collect_json_strings(ans_val, &mut answers);
    }

    if let Some(query) = string_field(obj, "query") {
        let mut attrs = BTreeMap::new();
        attrs.insert("zeek_log".to_owned(), "dns".to_owned());
        if let Some(qtype) = string_field(obj, "qtype_name") {
            attrs.insert("qtype_name".to_owned(), qtype);
        }
        if let Some(rcode) = string_field(obj, "rcode_name") {
            attrs.insert("rcode_name".to_owned(), rcode);
        }
        if !answers.is_empty() {
            attrs.insert("answers".to_owned(), answers.join(","));
        }
        push_domain_or_ip(&query, attrs, extra_entities);
    }

    for ans in answers {
        push_domain_or_ip(&ans, BTreeMap::new(), extra_entities);
    }
}

fn extract_http_fields(
    obj: &Map<String, Value>,
    extra_entities: &mut Vec<EntityRef>,
    domains: &mut Vec<String>,
) {
    let host = string_field(obj, "host");
    let uri = string_field(obj, "uri");
    let method = string_field(obj, "method");
    let status_code = string_field(obj, "status_code");
    let user_agent = string_field(obj, "user_agent");

    let mut attrs = BTreeMap::new();
    attrs.insert("zeek_log".to_owned(), "http".to_owned());
    if let Some(u) = &uri {
        attrs.insert("http_uri".to_owned(), u.clone());
    }
    if let Some(m) = &method {
        attrs.insert("http_method".to_owned(), m.clone());
    }
    if let Some(sc) = &status_code {
        attrs.insert("status_code".to_owned(), sc.clone());
    }
    if let Some(ua) = &user_agent {
        attrs.insert("user_agent".to_owned(), ua.clone());
    }

    if let Some(raw_host) = host {
        attrs.insert("http_host".to_owned(), raw_host.clone());
        let stripped = strip_host_port(&raw_host);
        push_domain_or_ip(stripped, attrs, extra_entities);
    } else if let Some(raw_uri) = &uri
        && let Ok(parsed) = Url::parse(raw_uri)
        && let Some(url_host) = parsed.host_str()
    {
        push_domain_or_ip(url_host, attrs, extra_entities);
    }

    if let Some(raw_uri) = &uri
        && let Ok(parsed) = Url::parse(raw_uri)
        && let Some(url_host) = parsed.host_str()
        && url_host.parse::<IpAddr>().is_err()
    {
        domains.push(url_host.to_owned());
    }
}

fn extract_ssl_fields(obj: &Map<String, Value>, extra_entities: &mut Vec<EntityRef>) {
    let server_name = string_field(obj, "server_name");
    let ja3 = string_field(obj, "ja3");
    let ja3s = string_field(obj, "ja3s");
    let version = string_field(obj, "version");
    let cipher = string_field(obj, "cipher");

    let mut attrs = BTreeMap::new();
    attrs.insert("zeek_log".to_owned(), "ssl".to_owned());
    if let Some(j) = &ja3 {
        attrs.insert("ja3".to_owned(), j.clone());
    }
    if let Some(js) = &ja3s {
        attrs.insert("ja3s".to_owned(), js.clone());
    }
    if let Some(v) = &version {
        attrs.insert("tls_version".to_owned(), v.clone());
    }
    if let Some(c) = &cipher {
        attrs.insert("cipher".to_owned(), c.clone());
    }

    if let Some(sni) = server_name {
        attrs.insert("server_name".to_owned(), sni.clone());
        push_domain_or_ip(&sni, attrs, extra_entities);
    } else if let Some(j) = ja3 {
        extra_entities.push(EntityRef {
            kind: EntityKind::Rule,
            id: format!("ja3:{j}"),
            label: format!("JA3 {j}"),
            attributes: attrs,
        });
    }
}

fn extract_notice_fields(
    obj: &Map<String, Value>,
    extra_entities: &mut Vec<EntityRef>,
    rule_ids: &mut Vec<String>,
) {
    let note = string_field(obj, "note");
    let msg = string_field(obj, "msg");
    let sub = string_field(obj, "sub");

    let mut attrs = BTreeMap::new();
    attrs.insert("zeek_log".to_owned(), "notice".to_owned());
    if let Some(n) = &note {
        attrs.insert("note".to_owned(), n.clone());
    }
    if let Some(m) = &msg {
        attrs.insert("msg".to_owned(), m.clone());
    }
    if let Some(s) = &sub {
        attrs.insert("sub".to_owned(), s.clone());
    }

    if let Some(n) = note {
        extra_entities.push(EntityRef {
            kind: EntityKind::Rule,
            id: n.clone(),
            label: n,
            attributes: attrs,
        });
    } else if let Some(m) = msg {
        extra_entities.push(EntityRef {
            kind: EntityKind::Rule,
            id: "zeek:notice".to_owned(),
            label: m,
            attributes: attrs,
        });
    }

    if let Some(rule_id) = string_field(obj, "rule_id") {
        rule_ids.push(rule_id);
    }
    for domain_key in ["domain", "query", "server_name"] {
        if let Some(d) = string_field(obj, domain_key) {
            push_domain_or_ip(&d, BTreeMap::new(), extra_entities);
        }
    }
}

fn resolve_zeek_severity(obj: &Map<String, Value>, log_kind: ZeekLogKind) -> Severity {
    if let Some(raw_sev) = string_field(obj, "severity")
        && let Some(sev) = parse_severity(&raw_sev)
    {
        return sev;
    }
    if log_kind != ZeekLogKind::Notice {
        return Severity::Info;
    }

    let mut actions = Vec::new();
    if let Some(act_val) = obj.get("actions") {
        collect_json_strings(act_val, &mut actions);
    }
    let actions_joined = actions.join(" ").to_ascii_uppercase();
    if actions_joined.contains("ACTION_DROP") {
        return Severity::Critical;
    }

    let note_msg = format!(
        "{} {}",
        string_field(obj, "note").unwrap_or_default(),
        string_field(obj, "msg").unwrap_or_default()
    )
    .to_ascii_lowercase();

    if note_msg.contains("critical")
        || note_msg.contains("ransom")
        || note_msg.contains("exploit")
        || note_msg.contains("backdoor")
    {
        return Severity::Critical;
    }
    if actions_joined.contains("ACTION_ALARM")
        || actions_joined.contains("ACTION_EMAIL")
        || note_msg.contains("high")
        || note_msg.contains("c2")
        || note_msg.contains("beacon")
        || note_msg.contains("malware")
        || note_msg.contains("exfil")
        || note_msg.contains("sql_injection")
        || note_msg.contains("attack")
        || note_msg.contains("brute")
    {
        return Severity::High;
    }
    if note_msg.contains("low") {
        return Severity::Low;
    }
    Severity::Medium
}

fn extract_zeek_confidence(obj: &Map<String, Value>, log_kind: ZeekLogKind) -> f64 {
    if let Some(c) = obj
        .get("confidence")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite() && (0.0..=1.0).contains(v))
    {
        return c;
    }
    match log_kind {
        ZeekLogKind::Notice => 0.85,
        _ => 0.75,
    }
}

fn extract_mitre_fields(obj: &Map<String, Value>) -> Vec<String> {
    let mut raw = Vec::new();
    for key in [
        "mitre_tactics",
        "mitre",
        "tactics",
        "techniques",
        "tags",
        "notice_tags",
    ] {
        if let Some(val) = obj.get(key) {
            collect_json_strings(val, &mut raw);
        }
    }
    raw
}

fn collect_json_strings(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::String(s) => {
            for part in s.split(',') {
                let t = part.trim();
                if !t.is_empty() && t != "-" {
                    out.push(t.to_owned());
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_json_strings(item, out);
            }
        }
        _ => {}
    }
}

fn strip_host_port(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((host, _port)) = rest.split_once("]:")
    {
        return host;
    }
    if trimmed.matches(':').count() == 1
        && let Some((host, port)) = trimmed.split_once(':')
        && !host.is_empty()
        && port.parse::<u16>().is_ok()
    {
        return host;
    }
    trimmed
}

fn push_domain_or_ip(
    raw: &str,
    attributes: BTreeMap<String, String>,
    extra_entities: &mut Vec<EntityRef>,
) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if !ip.is_unspecified() {
            let ip_str = ip.to_string();
            extra_entities.push(EntityRef {
                kind: EntityKind::Ip,
                id: ip_str.clone(),
                label: ip_str,
                attributes,
            });
        }
        return;
    }
    let norm_domain = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if !norm_domain.is_empty() {
        extra_entities.push(EntityRef {
            kind: EntityKind::Domain,
            id: norm_domain.clone(),
            label: norm_domain,
            attributes,
        });
    }
}
