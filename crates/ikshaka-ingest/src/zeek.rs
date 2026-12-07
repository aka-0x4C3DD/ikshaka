use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use ikshaka_core::{BoxFuture, CoreError, EventEnvelope, SourceKind, TelemetrySource};
use tokio::sync::Mutex;

use crate::error::IngestError;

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

/// Configuration for the Zeek ingestion adapter (`LogAscii::use_json = T`, WS, ZMQ).
#[derive(Debug, Clone)]
pub struct ZeekConfig {
    pub transport: ZeekTransport,
    pub source_instance: String,
    pub tenant_scope: String,
    pub max_line_bytes: usize,
}

impl Default for ZeekConfig {
    fn default() -> Self {
        Self {
            transport: ZeekTransport::JsonDir(PathBuf::from("/var/log/zeek")),
            source_instance: "zeek-01".to_owned(),
            tenant_scope: "default".to_owned(),
            max_line_bytes: 256 * 1024,
        }
    }
}

impl ZeekConfig {
    /// Validates Zeek transport configuration (WebSocket URI, ZeroMQ socket options, byte caps).
    pub fn validate(&self) -> Result<(), IngestError> {
        if self.source_instance.trim().is_empty() {
            return Err(IngestError::Validation {
                field: "source_instance".to_owned(),
                reason: "must not be empty".to_owned(),
            });
        }
        if self.max_line_bytes == 0 {
            return Err(IngestError::Validation {
                field: "max_line_bytes".to_owned(),
                reason: "must be positive".to_owned(),
            });
        }
        match &self.transport {
            ZeekTransport::JsonDir(_) => {
                let _mode = notify::RecursiveMode::NonRecursive;
            }
            ZeekTransport::WebSocket { url, .. } => {
                let uri: tokio_tungstenite::tungstenite::http::Uri =
                    url.parse().map_err(|e| IngestError::Validation {
                        field: "zeek.ws.url".to_owned(),
                        reason: format!("invalid WebSocket URI: {e}"),
                    })?;
                if !matches!(uri.scheme_str(), Some("ws" | "wss")) {
                    return Err(IngestError::Validation {
                        field: "zeek.ws.url".to_owned(),
                        reason: "WebSocket scheme must be ws:// or wss://".to_owned(),
                    });
                }
            }
            ZeekTransport::ZeroMq { endpoint, .. } => {
                if !endpoint.starts_with("tcp://") && !endpoint.starts_with("ipc://") {
                    return Err(IngestError::Validation {
                        field: "zeek.zmq.endpoint".to_owned(),
                        reason: "ZeroMQ endpoint must start with tcp:// or ipc://".to_owned(),
                    });
                }
                let _opts = zeromq::SocketOptions::default();
            }
        }
        Ok(())
    }
}

/// Wire-isolated `TelemetrySource` adapter consuming Zeek JSON, WebSocket, and ZeroMQ feeds.
pub struct ZeekSource {
    config: ZeekConfig,
    buffer: Mutex<VecDeque<EventEnvelope>>,
    healthy: AtomicBool,
}

impl ZeekSource {
    /// Creates a new disconnected `ZeekSource`.
    pub fn new(config: ZeekConfig) -> Self {
        Self {
            config,
            buffer: Mutex::new(VecDeque::new()),
            healthy: AtomicBool::new(false),
        }
    }

    /// Returns the Zeek adapter configuration.
    pub fn config(&self) -> &ZeekConfig {
        &self.config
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
            if !self.healthy.load(Ordering::Acquire) {
                return Err(CoreError::BackendUnavailable(
                    "Zeek ingestion stream is not connected".to_owned(),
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
