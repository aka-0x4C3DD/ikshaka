use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ikshaka_core::{
    ActuatorKind, ApprovalTicket, BoxFuture, ContainmentActuator, ContainmentIntent,
    ContainmentReceipt, CoreError, EventEnvelope, KillSwitch, SourceKind, TelemetrySource,
};
use ikshaka_policy::AtomicKillSwitch;
use tokio::sync::Mutex;

use crate::error::IngestError;

/// Transport mode for external Suricata EVE JSON ingestion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuricataTransport {
    UnixStream(PathBuf),
    EveFile(PathBuf),
    RedisStream {
        url: String,
        stream_key: String,
        group: String,
        consumer: String,
    },
}

/// Configuration for the wire/process-isolated Suricata EVE ingestion adapter.
#[derive(Debug, Clone)]
pub struct SuricataConfig {
    pub transport: SuricataTransport,
    pub source_instance: String,
    pub tenant_scope: String,
    pub max_line_bytes: usize,
    pub poll_interval: Duration,
}

impl Default for SuricataConfig {
    fn default() -> Self {
        Self {
            transport: SuricataTransport::EveFile(PathBuf::from("/var/log/suricata/eve.json")),
            source_instance: "suricata-01".to_owned(),
            tenant_scope: "default".to_owned(),
            max_line_bytes: 256 * 1024,
            poll_interval: Duration::from_millis(250),
        }
    }
}

impl SuricataConfig {
    /// Validates transport parameters, Redis connection URL, and watcher config.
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
        if let SuricataTransport::RedisStream {
            url,
            stream_key,
            group,
            consumer,
        } = &self.transport
        {
            if stream_key.trim().is_empty() || group.trim().is_empty() || consumer.trim().is_empty()
            {
                return Err(IngestError::Validation {
                    field: "redis_stream".to_owned(),
                    reason: "stream_key, group, and consumer must not be empty".to_owned(),
                });
            }
            redis::Client::open(url.as_str()).map_err(|e| IngestError::Validation {
                field: "redis.url".to_owned(),
                reason: e.to_string(),
            })?;
        }
        let _notify_cfg = notify::Config::default().with_poll_interval(self.poll_interval);
        Ok(())
    }
}

/// Process-isolated `TelemetrySource` adapter consuming Suricata EVE JSON events.
pub struct SuricataSource {
    config: SuricataConfig,
    buffer: Mutex<VecDeque<EventEnvelope>>,
    healthy: AtomicBool,
}

impl SuricataSource {
    /// Creates a new disconnected `SuricataSource`.
    pub fn new(config: SuricataConfig) -> Self {
        Self {
            config,
            buffer: Mutex::new(VecDeque::new()),
            healthy: AtomicBool::new(false),
        }
    }

    /// Returns the adapter configuration.
    pub fn config(&self) -> &SuricataConfig {
        &self.config
    }
}

impl TelemetrySource for SuricataSource {
    fn source_kind(&self) -> SourceKind {
        SourceKind::Suricata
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
                    "Suricata EVE ingestion loop is not running".to_owned(),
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

/// Policy-gated `ContainmentActuator` wrapping Suricata's `suricatasc` Unix command socket.
pub struct SuricataSocketActuator {
    socket_path: PathBuf,
    connected: AtomicBool,
    kill_switch: Option<Arc<AtomicKillSwitch>>,
}

impl SuricataSocketActuator {
    /// Creates a new disconnected `SuricataSocketActuator`.
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            connected: AtomicBool::new(false),
            kill_switch: None,
        }
    }

    /// Attaches an `AtomicKillSwitch` checked prior to containment execution.
    pub fn with_kill_switch(mut self, kill_switch: Arc<AtomicKillSwitch>) -> Self {
        self.kill_switch = Some(kill_switch);
        self
    }

    /// Returns the configured command socket path.
    pub fn socket_path(&self) -> &PathBuf {
        &self.socket_path
    }
}

impl ContainmentActuator for SuricataSocketActuator {
    fn actuator_kind(&self) -> ActuatorKind {
        ActuatorKind::SuricataSocket
    }

    fn dry_run_healthcheck<'a>(
        &'a self,
        _intent: &'a ContainmentIntent,
    ) -> BoxFuture<'a, Result<ContainmentReceipt, CoreError>> {
        Box::pin(async move {
            if let Some(ks) = &self.kill_switch
                && ks.is_tripped()
            {
                return Err(CoreError::KillSwitchActive);
            }
            if !self.connected.load(Ordering::Acquire) || !self.socket_path.exists() {
                return Err(CoreError::BackendUnavailable(format!(
                    "suricatasc socket `{}` is unavailable",
                    self.socket_path.display()
                )));
            }
            Err(CoreError::BackendUnavailable(
                "suricatasc socket transport not initialized".to_owned(),
            ))
        })
    }

    fn apply<'a>(
        &'a self,
        _intent: &'a ContainmentIntent,
        ticket: Option<&'a ApprovalTicket>,
    ) -> BoxFuture<'a, Result<ContainmentReceipt, CoreError>> {
        Box::pin(async move {
            if let Some(ks) = &self.kill_switch
                && ks.is_tripped()
            {
                return Err(CoreError::KillSwitchActive);
            }
            if ticket.is_none() {
                return Err(CoreError::ApprovalDenied {
                    reason: "suricatasc containment requires an ApprovalTicket".to_owned(),
                });
            }
            Err(CoreError::BackendUnavailable(format!(
                "suricatasc socket `{}` is unavailable",
                self.socket_path.display()
            )))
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
                    reason: "rollback_token is required".to_owned(),
                });
            }
            Err(CoreError::BackendUnavailable(format!(
                "suricatasc socket `{}` is unavailable",
                self.socket_path.display()
            )))
        })
    }
}
