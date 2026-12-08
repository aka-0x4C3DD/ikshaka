#![forbid(unsafe_code)]
//! Stage 2 deep investigation orchestrator: 3-transport BYO Hermes ACP host
//! (`LocalSandbox`, `HardenedContainer`, `RemoteSshMtls`), embedded `ikshaka-mcp`
//! capability gateway, and SSRF-validated outbound HTTP research proxy.

pub mod error;
pub mod firewall;
pub mod mcp;
pub mod pool;
pub mod proxy;
pub mod transport;

use agent_client_protocol::{
    schema::ProtocolVersion as AcpProtocolVersion, v1::schema::InitializeRequest,
};
pub use error::InvestigateError;
pub use firewall::{HostFirewallConfig, HostFirewallContainmentActuator};
use ikshaka_core::AgentTransportMode;
pub use mcp::{
    IkshakaMcpServer, IkshakaMcpServerBuilder, IkshakaMcpState, ScopedSessionCredential,
};
pub use pool::{ClaimedEscalation, EscalationPriority, Stage2InvestigatorPool};
pub use proxy::{AuditedHttpFetch, DnsLookupFn, ProxyServerHandle, SandboxEgressProxy};
use rmcp::model::ProtocolVersion as McpProtocolVersion;
use serde::{Deserialize, Serialize};
pub use transport::{
    AcpPersistentSession, AcpSessionConfig, ContainerAgentTransport, LocalSandboxAgentTransport,
    RemoteAcpAgentTransport, RemoteAcpBackend, RemoteGatewayAttestation, RemoteMtlsAcpConfig,
    RemoteMtlsAcpServerConfig, RemoteSshAcpConfig,
};

/// Hard upper cap on concurrent Stage 2 investigation sessions (`threat-model.md` §6.3).
pub const MAX_CONCURRENT_STAGE2_SESSIONS: usize = 8;

/// Builds the baseline ACP v1 [`InitializeRequest`] used by `AgentTransport` handshakes.
pub fn default_acp_initialize_request() -> InitializeRequest {
    InitializeRequest::new(AcpProtocolVersion::V1)
}

/// Returns the latest MCP protocol version supported by the embedded `ikshaka-mcp` gateway.
pub fn mcp_latest_protocol_version() -> McpProtocolVersion {
    McpProtocolVersion::LATEST
}

/// Baseline runtime bounds for Stage 2 investigation orchestration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigateConfig {
    pub transport_mode: AgentTransportMode,
    pub max_concurrent_sessions: usize,
    pub turn_timeout_secs: u64,
}

impl Default for InvestigateConfig {
    fn default() -> Self {
        Self {
            transport_mode: AgentTransportMode::LocalSandbox,
            max_concurrent_sessions: 2,
            turn_timeout_secs: 90,
        }
    }
}

impl InvestigateConfig {
    /// Reports whether the configured transport enforces host OS or OCI container isolation.
    ///
    /// Remote SSH/mTLS enforces gateway auth and `ikshaka-mcp` authorization only and
    /// explicitly returns `false`.
    pub fn enforces_host_os_sandbox(&self) -> bool {
        self.transport_mode.enforces_host_os_sandbox()
    }

    /// Validates bounded concurrency and wall-clock turn timeout settings.
    pub fn validate(&self) -> Result<(), InvestigateError> {
        if self.max_concurrent_sessions == 0
            || self.max_concurrent_sessions > MAX_CONCURRENT_STAGE2_SESSIONS
        {
            return Err(InvestigateError::Validation {
                field: "max_concurrent_sessions".to_owned(),
                reason: format!("must be within 1..={MAX_CONCURRENT_STAGE2_SESSIONS}"),
            });
        }
        if self.turn_timeout_secs == 0 {
            return Err(InvestigateError::Validation {
                field: "turn_timeout_secs".to_owned(),
                reason: "must be greater than zero".to_owned(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ikshaka_core::CoreError;

    #[test]
    fn investigate_config_enforces_session_bounds_and_transport_honesty() {
        let local = InvestigateConfig::default();
        assert!(local.validate().is_ok());
        assert!(local.enforces_host_os_sandbox());

        let container = InvestigateConfig {
            transport_mode: AgentTransportMode::HardenedContainer,
            ..local.clone()
        };
        assert!(container.enforces_host_os_sandbox());

        let remote = InvestigateConfig {
            transport_mode: AgentTransportMode::RemoteSshMtls,
            ..local.clone()
        };
        assert!(!remote.enforces_host_os_sandbox());

        let zero_sessions = InvestigateConfig {
            max_concurrent_sessions: 0,
            ..local.clone()
        };
        assert!(matches!(
            zero_sessions.validate(),
            Err(InvestigateError::Validation { .. })
        ));

        let too_many = InvestigateConfig {
            max_concurrent_sessions: MAX_CONCURRENT_STAGE2_SESSIONS + 1,
            ..local
        };
        assert!(matches!(
            too_many.validate(),
            Err(InvestigateError::Validation { .. })
        ));
    }

    #[test]
    fn investigate_error_maps_kill_switch_and_protocol_to_core_error() {
        let halt: CoreError = InvestigateError::KillSwitchActive.into();
        assert!(matches!(halt, CoreError::KillSwitchActive));

        let proto: CoreError = InvestigateError::Protocol("bad jsonrpc frame".to_owned()).into();
        assert!(matches!(proto, CoreError::Transport(_)));

        let acp_init = default_acp_initialize_request();
        assert_eq!(acp_init.protocol_version, AcpProtocolVersion::V1);
        assert!(!mcp_latest_protocol_version().as_str().is_empty());
    }
}
