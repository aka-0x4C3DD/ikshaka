use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ikshaka_core::{
    ActuatorKind, ApprovalTicket, BoxFuture, ContainmentActuator, ContainmentIntent,
    ContainmentReceipt, CoreError, EventEnvelope, KillSwitch, SourceKind, TelemetrySource,
};
use ikshaka_policy::AtomicKillSwitch;
use ikshaka_storage::CursorDedupStore;
use tokio::sync::Mutex;
use tonic::transport::{ClientTlsConfig, Endpoint};

use crate::error::IngestError;
use crate::tls::tonic_client_mtls_config;

/// Clean-room generated gRPC wire types and `API` client/server for Velociraptor `:8001`.
pub mod proto {
    tonic::include_proto!("proto");
}

/// Configuration for the Velociraptor mTLS gRPC ingestion source and containment actuator.
#[derive(Debug, Clone)]
pub struct VelociraptorConfig {
    pub endpoint: String,
    pub domain_name: String,
    pub source_instance: String,
    pub tenant_scope: String,
    pub ca_pem: Vec<u8>,
    pub ro_cert_pem: Vec<u8>,
    pub ro_key_pem: Vec<u8>,
    pub rw_cert_pem: Option<Vec<u8>>,
    pub rw_key_pem: Option<Vec<u8>>,
    pub poll_vql: String,
    pub max_frame_bytes: usize,
}

impl Default for VelociraptorConfig {
    fn default() -> Self {
        Self {
            endpoint: "https://127.0.0.1:8001".to_owned(),
            domain_name: "localhost".to_owned(),
            source_instance: "velociraptor-01".to_owned(),
            tenant_scope: "default".to_owned(),
            ca_pem: Vec::new(),
            ro_cert_pem: Vec::new(),
            ro_key_pem: Vec::new(),
            rw_cert_pem: None,
            rw_key_pem: None,
            poll_vql: "SELECT * FROM watch_monitoring()".to_owned(),
            max_frame_bytes: 4 * 1024 * 1024,
        }
    }
}

impl VelociraptorConfig {
    /// Validates endpoint URL, non-empty identifiers, and frame budget.
    pub fn validate(&self) -> Result<(), IngestError> {
        let parsed = url::Url::parse(&self.endpoint).map_err(|e| IngestError::Validation {
            field: "endpoint".to_owned(),
            reason: format!("invalid URL: {e}"),
        })?;
        if parsed.scheme() != "https" {
            return Err(IngestError::Validation {
                field: "endpoint".to_owned(),
                reason: "Velociraptor gRPC endpoint must use https:// mTLS".to_owned(),
            });
        }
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

    /// Builds a read-only mTLS `ClientTlsConfig` for telemetry queries.
    pub fn ro_client_tls(&self) -> Result<ClientTlsConfig, IngestError> {
        if self.ca_pem.is_empty() || self.ro_cert_pem.is_empty() || self.ro_key_pem.is_empty() {
            return Err(IngestError::Tls(
                "Velociraptor RO mTLS credentials must be non-empty".to_owned(),
            ));
        }
        Ok(tonic_client_mtls_config(
            &self.ro_cert_pem,
            &self.ro_key_pem,
            &self.ca_pem,
            &self.domain_name,
        ))
    }

    /// Builds a read-write mTLS `ClientTlsConfig` restricted to policy-gated containment.
    pub fn rw_client_tls(&self) -> Result<ClientTlsConfig, IngestError> {
        let (Some(cert), Some(key)) = (&self.rw_cert_pem, &self.rw_key_pem) else {
            return Err(IngestError::Tls(
                "Velociraptor RW mTLS credentials are not configured".to_owned(),
            ));
        };
        if self.ca_pem.is_empty() || cert.is_empty() || key.is_empty() {
            return Err(IngestError::Tls(
                "Velociraptor RW mTLS credentials must be non-empty".to_owned(),
            ));
        }
        Ok(tonic_client_mtls_config(
            cert,
            key,
            &self.ca_pem,
            &self.domain_name,
        ))
    }

    /// Constructs a `tonic::transport::Endpoint` configured for RO mTLS.
    pub fn ro_endpoint(&self) -> Result<Endpoint, IngestError> {
        self.validate()?;
        let tls = self.ro_client_tls()?;
        Endpoint::from_shared(self.endpoint.clone())
            .map_err(|e| IngestError::Validation {
                field: "endpoint".to_owned(),
                reason: e.to_string(),
            })?
            .tls_config(tls)
            .map_err(|e| IngestError::Tls(e.to_string()))
    }
}

/// Wire-isolated `TelemetrySource` adapter consuming VQL event streams from Velociraptor `:8001`.
pub struct VelociraptorSource {
    config: VelociraptorConfig,
    buffer: Mutex<VecDeque<EventEnvelope>>,
    healthy: AtomicBool,
    cursor_store: Option<Arc<CursorDedupStore>>,
}

impl VelociraptorSource {
    /// Creates a new disconnected `VelociraptorSource`.
    pub fn new(config: VelociraptorConfig) -> Self {
        Self {
            config,
            buffer: Mutex::new(VecDeque::new()),
            healthy: AtomicBool::new(false),
            cursor_store: None,
        }
    }

    /// Attaches a durable `CursorDedupStore` for VQL stream offsets.
    pub fn with_cursor_store(mut self, store: Arc<CursorDedupStore>) -> Self {
        self.cursor_store = Some(store);
        self
    }

    /// Returns the source configuration.
    pub fn config(&self) -> &VelociraptorConfig {
        &self.config
    }

    /// Decodes a protobuf `VqlResponse` message size against `max_frame_bytes`.
    pub fn validate_response_frame(
        &self,
        response: &proto::VqlResponse,
    ) -> Result<(), IngestError> {
        let len = prost::Message::encoded_len(response);
        crate::rate_limit::check_frame_bytes(len, self.config.max_frame_bytes)
    }

    /// Returns attached cursor store if configured.
    pub fn cursor_store(&self) -> Option<&Arc<CursorDedupStore>> {
        self.cursor_store.as_ref()
    }
}

impl TelemetrySource for VelociraptorSource {
    fn source_kind(&self) -> SourceKind {
        SourceKind::Velociraptor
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
                    "Velociraptor gRPC mTLS stream is not connected".to_owned(),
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

/// Policy-gated `ContainmentActuator` executing `CreateHunt` / `CancelHunt` over RW mTLS `:8001`.
pub struct VelociraptorActuator {
    config: VelociraptorConfig,
    connected: AtomicBool,
    kill_switch: Option<Arc<AtomicKillSwitch>>,
}

impl VelociraptorActuator {
    /// Creates a new disconnected `VelociraptorActuator`.
    pub fn new(config: VelociraptorConfig) -> Self {
        Self {
            config,
            connected: AtomicBool::new(false),
            kill_switch: None,
        }
    }

    /// Attaches an `AtomicKillSwitch` checked prior to containment execution.
    pub fn with_kill_switch(mut self, kill_switch: Arc<AtomicKillSwitch>) -> Self {
        self.kill_switch = Some(kill_switch);
        self
    }

    /// Returns the actuator configuration.
    pub fn config(&self) -> &VelociraptorConfig {
        &self.config
    }

    fn check_preconditions(&self) -> Result<(), CoreError> {
        if let Some(ks) = &self.kill_switch
            && ks.is_tripped()
        {
            return Err(CoreError::KillSwitchActive);
        }
        if !self.connected.load(Ordering::Acquire) {
            return Err(CoreError::BackendUnavailable(
                "Velociraptor RW mTLS actuator is not connected".to_owned(),
            ));
        }
        Ok(())
    }
}

impl ContainmentActuator for VelociraptorActuator {
    fn actuator_kind(&self) -> ActuatorKind {
        ActuatorKind::VelociraptorHunt
    }

    fn dry_run_healthcheck<'a>(
        &'a self,
        intent: &'a ContainmentIntent,
    ) -> BoxFuture<'a, Result<ContainmentReceipt, CoreError>> {
        Box::pin(async move {
            if intent.target.trim().is_empty() {
                return Err(CoreError::Validation {
                    field: "target".to_owned(),
                    reason: "containment target must not be empty".to_owned(),
                });
            }
            self.check_preconditions()?;
            Err(CoreError::BackendUnavailable(
                "Velociraptor RW healthcheck requires active gRPC channel".to_owned(),
            ))
        })
    }

    fn apply<'a>(
        &'a self,
        intent: &'a ContainmentIntent,
        ticket: Option<&'a ApprovalTicket>,
    ) -> BoxFuture<'a, Result<ContainmentReceipt, CoreError>> {
        Box::pin(async move {
            if ticket.is_none() {
                return Err(CoreError::ApprovalDenied {
                    reason: "Velociraptor RW hunt requires an ApprovalTicket".to_owned(),
                });
            }
            if intent.rollback_token.trim().is_empty() {
                return Err(CoreError::Validation {
                    field: "rollback_token".to_owned(),
                    reason: "rollback_token is mandatory before applying containment".to_owned(),
                });
            }
            self.check_preconditions()?;
            Err(CoreError::BackendUnavailable(
                "Velociraptor RW apply requires active gRPC channel".to_owned(),
            ))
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
                    reason: "cannot rollback without rollback_token".to_owned(),
                });
            }
            if !self.connected.load(Ordering::Acquire) {
                return Err(CoreError::BackendUnavailable(
                    "Velociraptor RW mTLS actuator is not connected".to_owned(),
                ));
            }
            Err(CoreError::BackendUnavailable(
                "Velociraptor RW rollback requires active gRPC channel".to_owned(),
            ))
        })
    }
}
