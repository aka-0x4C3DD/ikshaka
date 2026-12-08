use std::net::IpAddr;
use std::path::PathBuf;

pub use ikshaka_core::DeploymentTopology;
use ikshaka_policy::{EgressPolicyConfig, RuntimePolicyAttestation, validate_egress_url};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::TriageError;

pub const SEMIF_MAX_TOKENS_CAP: usize = 4_000;
pub const SEMIF_MAX_CHOICE_OPTIONS_CAP: usize = 16;
pub const KEV_SMALL_MAX_TOKENS_CAP: usize = 6_000;
pub const KEV_27B_MAX_TOKENS_CAP: usize = 48_000;
pub const CLOUD_JEV_MAX_TOKENS_CAP: usize = 48_000;
pub const KEV_MAX_CHOICE_OPTIONS_CAP: usize = 255;
pub const CUSTOM_MAX_TOKENS_CAP: usize = 65_536;

/// Non-autoregressive System-1 inference primitives supported across BYO endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum System1Primitive {
    Noul,
    Choice,
    Score,
    Box,
}

impl System1Primitive {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Noul => "noul",
            Self::Choice => "choice",
            Self::Score => "score",
            Self::Box => "box",
        }
    }
}

/// BYO Stage 1 `/v1/systemone` provider classification governing context and primitive ceilings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum System1EndpointKind {
    SemIfOpenJev,
    KevSmall,
    Kev27B,
    CloudJev,
    Custom,
}

impl System1EndpointKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SemIfOpenJev => "semif_openjev",
            Self::KevSmall => "kev_small",
            Self::Kev27B => "kev_27b",
            Self::CloudJev => "cloud_jev",
            Self::Custom => "custom",
        }
    }
}

/// Transport endpoint targeting a BYO `/v1/systemone` HTTP(S) service or local `0600` UDS socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum System1TransportConfig {
    HttpUrl(String),
    UnixSocket(PathBuf),
}

/// Operator-configured BYO Stage 1 `/v1/systemone` profile enforcing token, primitive,
/// topology, PII-redaction, and calibration invariants.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct System1EndpointProfile {
    pub name: String,
    pub kind: System1EndpointKind,
    pub topology: DeploymentTopology,
    pub transport: System1TransportConfig,
    pub model_id: String,
    pub max_tokens: usize,
    pub max_choice_options: usize,
    pub supported_primitives: Vec<System1Primitive>,
    pub calibrated: bool,
    pub calibration_temperature: Option<f64>,
    pub requires_pii_scrubbing: bool,
    #[serde(default)]
    pub allowlisted_hosts: Vec<String>,
    pub keyring_credential_key: Option<String>,
    pub custom_ca_pem: Option<String>,
}

impl System1EndpointProfile {
    /// Preset for external `/v1/systemone`-wrapped `SemIf-OpenJev` (`<=4k`, `noul`/`choice<=16`).
    pub fn semif_openjev(
        name: impl Into<String>,
        transport: System1TransportConfig,
        model_id: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            kind: System1EndpointKind::SemIfOpenJev,
            topology: DeploymentTopology::OnPremAirGapped,
            transport,
            model_id: model_id.into(),
            max_tokens: SEMIF_MAX_TOKENS_CAP,
            max_choice_options: SEMIF_MAX_CHOICE_OPTIONS_CAP,
            supported_primitives: vec![System1Primitive::Noul, System1Primitive::Choice],
            calibrated: false,
            calibration_temperature: None,
            requires_pii_scrubbing: false,
            allowlisted_hosts: Vec::new(),
            keyring_credential_key: None,
            custom_ca_pem: None,
        }
    }

    /// Preset for self-hosted `Kev <= 9B` (`<=6k` validated Stage 1 budget, `noul`/`choice`/`score`).
    pub fn kev_small(
        name: impl Into<String>,
        transport: System1TransportConfig,
        model_id: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            kind: System1EndpointKind::KevSmall,
            topology: DeploymentTopology::OnPremAirGapped,
            transport,
            model_id: model_id.into(),
            max_tokens: KEV_SMALL_MAX_TOKENS_CAP,
            max_choice_options: KEV_MAX_CHOICE_OPTIONS_CAP,
            supported_primitives: vec![
                System1Primitive::Noul,
                System1Primitive::Choice,
                System1Primitive::Score,
            ],
            calibrated: false,
            calibration_temperature: None,
            requires_pii_scrubbing: false,
            allowlisted_hosts: Vec::new(),
            keyring_credential_key: None,
            custom_ca_pem: None,
        }
    }

    /// Preset for self-hosted `Kev-27B` (`<=48k` budget, `noul`/`choice`/`score`).
    pub fn kev_27b(
        name: impl Into<String>,
        transport: System1TransportConfig,
        model_id: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            kind: System1EndpointKind::Kev27B,
            topology: DeploymentTopology::OnPremAirGapped,
            transport,
            model_id: model_id.into(),
            max_tokens: KEV_27B_MAX_TOKENS_CAP,
            max_choice_options: KEV_MAX_CHOICE_OPTIONS_CAP,
            supported_primitives: vec![
                System1Primitive::Noul,
                System1Primitive::Choice,
                System1Primitive::Score,
            ],
            calibrated: false,
            calibration_temperature: None,
            requires_pii_scrubbing: false,
            allowlisted_hosts: Vec::new(),
            keyring_credential_key: None,
            custom_ca_pem: None,
        }
    }

    /// Preset for cloud BYO TypeSafe `Jev AI` (`HybridEdgeCloud`, mandatory PII scrubbing, `<=48k`).
    pub fn cloud_jev(
        name: impl Into<String>,
        https_url: impl Into<String>,
        model_id: impl Into<String>,
    ) -> Self {
        let url = https_url.into();
        let host = Url::parse(&url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_else(|| "api.typesafe.ai".to_owned());
        Self {
            name: name.into(),
            kind: System1EndpointKind::CloudJev,
            topology: DeploymentTopology::HybridEdgeCloud,
            transport: System1TransportConfig::HttpUrl(url),
            model_id: model_id.into(),
            max_tokens: CLOUD_JEV_MAX_TOKENS_CAP,
            max_choice_options: KEV_MAX_CHOICE_OPTIONS_CAP,
            supported_primitives: vec![
                System1Primitive::Noul,
                System1Primitive::Choice,
                System1Primitive::Score,
                System1Primitive::Box,
            ],
            calibrated: false,
            calibration_temperature: None,
            requires_pii_scrubbing: true,
            allowlisted_hosts: vec![host],
            keyring_credential_key: Some("jev_api_key".to_owned()),
            custom_ca_pem: None,
        }
    }

    /// Marks the endpoint profile as operator-attested calibrated (required before autonomous Tier 1 containment).
    pub fn with_calibrated(mut self, calibrated: bool) -> Self {
        self.calibrated = calibrated;
        self
    }

    /// Sets an offline temperature scaling factor `T > 0.0` (from calibration benchmarks).
    pub fn with_calibration_temperature(mut self, temp: f64) -> Self {
        self.calibration_temperature = Some(temp);
        self
    }

    /// Attaches an explicit PEM-encoded CA bundle for custom HTTPS/mTLS endpoints.
    pub fn with_custom_ca_pem(mut self, ca_pem: impl Into<String>) -> Self {
        self.custom_ca_pem = Some(ca_pem.into());
        self
    }

    /// Configures explicit allowlisted LAN/cloud hostnames for egress validation.
    pub fn with_allowlisted_hosts<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowlisted_hosts = hosts.into_iter().map(Into::into).collect();
        self
    }

    /// Returns `true` when the transport targets a local Unix socket or loopback HTTP interface.
    pub fn is_local_transport(&self) -> bool {
        match &self.transport {
            System1TransportConfig::UnixSocket(_) => true,
            System1TransportConfig::HttpUrl(raw) => {
                Url::parse(raw).ok().is_some_and(|u| is_loopback_url(&u))
            }
        }
    }

    /// Returns `true` if outbound requests to this profile must pass `HybridEgressGate` scrubbing.
    pub fn must_scrub_pii(&self) -> bool {
        self.requires_pii_scrubbing
            || self.kind == System1EndpointKind::CloudJev
            || (self.topology == DeploymentTopology::HybridEdgeCloud && !self.is_local_transport())
    }

    /// Validates endpoint profile invariants, topology egress boundaries, and ceiling caps.
    pub fn validate(&self) -> Result<(), TriageError> {
        if self.name.trim().is_empty() {
            return Err(TriageError::Validation {
                field: "name".to_owned(),
                reason: "endpoint profile name must not be empty".to_owned(),
            });
        }
        if self.model_id.trim().is_empty() {
            return Err(TriageError::Validation {
                field: "model_id".to_owned(),
                reason: "model_id must not be empty".to_owned(),
            });
        }
        if self.supported_primitives.is_empty() {
            return Err(TriageError::Validation {
                field: "supported_primitives".to_owned(),
                reason: "at least one System-1 primitive must be enabled".to_owned(),
            });
        }
        if let Some(temp) = self.calibration_temperature
            && (!temp.is_finite() || temp <= 0.0)
        {
            return Err(TriageError::Validation {
                field: "calibration_temperature".to_owned(),
                reason: "must be a finite positive float".to_owned(),
            });
        }

        let (token_cap, option_cap) = match self.kind {
            System1EndpointKind::SemIfOpenJev => {
                for prim in &self.supported_primitives {
                    if matches!(prim, System1Primitive::Score | System1Primitive::Box) {
                        return Err(TriageError::UnsupportedPrimitive {
                            primitive: prim.as_str().to_owned(),
                            endpoint_kind: self.kind.as_str().to_owned(),
                        });
                    }
                }
                (SEMIF_MAX_TOKENS_CAP, SEMIF_MAX_CHOICE_OPTIONS_CAP)
            }
            System1EndpointKind::KevSmall => {
                if self.supported_primitives.contains(&System1Primitive::Box) {
                    return Err(TriageError::UnsupportedPrimitive {
                        primitive: System1Primitive::Box.as_str().to_owned(),
                        endpoint_kind: self.kind.as_str().to_owned(),
                    });
                }
                (KEV_SMALL_MAX_TOKENS_CAP, KEV_MAX_CHOICE_OPTIONS_CAP)
            }
            System1EndpointKind::Kev27B => {
                if self.supported_primitives.contains(&System1Primitive::Box) {
                    return Err(TriageError::UnsupportedPrimitive {
                        primitive: System1Primitive::Box.as_str().to_owned(),
                        endpoint_kind: self.kind.as_str().to_owned(),
                    });
                }
                (KEV_27B_MAX_TOKENS_CAP, KEV_MAX_CHOICE_OPTIONS_CAP)
            }
            System1EndpointKind::CloudJev => {
                if self.topology != DeploymentTopology::HybridEdgeCloud {
                    return Err(TriageError::PolicyViolation {
                        rule: "triage.cloud_jev_topology".to_owned(),
                        reason: "CloudJev requires HybridEdgeCloud topology".to_owned(),
                    });
                }
                if !self.requires_pii_scrubbing {
                    return Err(TriageError::PolicyViolation {
                        rule: "triage.cloud_jev_pii_scrub_required".to_owned(),
                        reason: "CloudJev requires mandatory PII scrubbing".to_owned(),
                    });
                }
                (CLOUD_JEV_MAX_TOKENS_CAP, KEV_MAX_CHOICE_OPTIONS_CAP)
            }
            System1EndpointKind::Custom => (CUSTOM_MAX_TOKENS_CAP, KEV_MAX_CHOICE_OPTIONS_CAP),
        };

        if self.max_tokens == 0 || self.max_tokens > token_cap {
            return Err(TriageError::TokenBudgetExceeded {
                estimated_tokens: self.max_tokens,
                limit: token_cap,
                endpoint_kind: self.kind.as_str().to_owned(),
            });
        }
        if !(2..=option_cap).contains(&self.max_choice_options) {
            return Err(TriageError::ChoiceOptionLimitExceeded {
                option_count: self.max_choice_options,
                max_options: option_cap,
                endpoint_kind: self.kind.as_str().to_owned(),
            });
        }

        self.validate_transport()
    }

    fn validate_transport(&self) -> Result<(), TriageError> {
        match &self.transport {
            System1TransportConfig::UnixSocket(path) => {
                if self.kind == System1EndpointKind::CloudJev {
                    return Err(TriageError::Validation {
                        field: "transport".to_owned(),
                        reason: "CloudJev cannot use a UnixSocket transport".to_owned(),
                    });
                }
                if path.as_os_str().is_empty() {
                    return Err(TriageError::Validation {
                        field: "transport.unix_socket".to_owned(),
                        reason: "Unix socket path must not be empty".to_owned(),
                    });
                }
                Ok(())
            }
            System1TransportConfig::HttpUrl(raw) => {
                let parsed = Url::parse(raw).map_err(|e| TriageError::Validation {
                    field: "transport.http_url".to_owned(),
                    reason: format!("invalid URL: {e}"),
                })?;
                if !matches!(parsed.scheme(), "http" | "https") {
                    return Err(TriageError::PolicyViolation {
                        rule: "triage.disallowed_scheme".to_owned(),
                        reason: format!("unsupported URL scheme `{}`", parsed.scheme()),
                    });
                }
                if !parsed.username().is_empty() || parsed.password().is_some() {
                    return Err(TriageError::PolicyViolation {
                        rule: "triage.url_userinfo_disallowed".to_owned(),
                        reason: "credentials must not be embedded in endpoint URL".to_owned(),
                    });
                }
                let host = parsed
                    .host_str()
                    .ok_or_else(|| TriageError::Validation {
                        field: "transport.http_url".to_owned(),
                        reason: "URL missing host".to_owned(),
                    })?
                    .trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .trim_end_matches('.')
                    .to_ascii_lowercase();

                if matches!(
                    host.as_str(),
                    "metadata.google.internal" | "metadata.goog" | "metadata" | "instance-data"
                ) {
                    return Err(TriageError::PolicyViolation {
                        rule: "triage.ssrf_metadata_blocked".to_owned(),
                        reason: format!("metadata host `{host}` is blocked"),
                    });
                }
                if let Ok(ip) = host.parse::<IpAddr>()
                    && !ip.is_loopback()
                    && is_imds_or_unspecified(ip)
                {
                    return Err(TriageError::PolicyViolation {
                        rule: "triage.ssrf_blocked_ip".to_owned(),
                        reason: format!("blocked address `{ip}`"),
                    });
                }

                let is_loopback = is_loopback_url(&parsed);
                if self.kind == System1EndpointKind::CloudJev && parsed.scheme() != "https" {
                    return Err(TriageError::PolicyViolation {
                        rule: "triage.cloud_https_required".to_owned(),
                        reason: "CloudJev requires HTTPS".to_owned(),
                    });
                }

                match self.topology {
                    DeploymentTopology::OnPremAirGapped => {
                        if !is_loopback {
                            let allowed = self.allowlisted_hosts.iter().any(|allowed| {
                                let a = allowed.trim().to_ascii_lowercase();
                                !a.is_empty()
                                    && (host == a
                                        || (host.len() > a.len()
                                            && host.ends_with(&a)
                                            && host.as_bytes()[host.len() - a.len() - 1] == b'.'))
                            });
                            if !allowed {
                                return Err(TriageError::PolicyViolation {
                                    rule: "triage.airgap_egress_denied".to_owned(),
                                    reason: format!(
                                        "non-loopback host `{host}` is not in OnPremAirGapped LAN allowlist"
                                    ),
                                });
                            }
                        }
                    }
                    DeploymentTopology::HybridEdgeCloud => {
                        if !is_loopback {
                            if parsed.scheme() != "https" {
                                return Err(TriageError::PolicyViolation {
                                    rule: "triage.hybrid_https_required".to_owned(),
                                    reason: "non-loopback Hybrid endpoint requires HTTPS"
                                        .to_owned(),
                                });
                            }
                            if !self.requires_pii_scrubbing {
                                return Err(TriageError::PolicyViolation {
                                    rule: "triage.hybrid_pii_scrub_required".to_owned(),
                                    reason: "non-loopback Hybrid endpoint requires PII scrubbing"
                                        .to_owned(),
                                });
                            }
                            let policy =
                                EgressPolicyConfig::hybrid_operator(&self.allowlisted_hosts);
                            validate_egress_url(raw, &policy)?;
                        }
                    }
                }
                Ok(())
            }
        }
    }

    /// Guards primitive support, option count limits, and token budget prior to wire dispatch.
    pub fn validate_request_capabilities(
        &self,
        primitive: System1Primitive,
        option_count: usize,
        estimated_tokens: usize,
    ) -> Result<(), TriageError> {
        if !self.supported_primitives.contains(&primitive) {
            return Err(TriageError::UnsupportedPrimitive {
                primitive: primitive.as_str().to_owned(),
                endpoint_kind: self.kind.as_str().to_owned(),
            });
        }
        if primitive == System1Primitive::Choice
            && !(2..=self.max_choice_options).contains(&option_count)
        {
            return Err(TriageError::ChoiceOptionLimitExceeded {
                option_count,
                max_options: self.max_choice_options,
                endpoint_kind: self.kind.as_str().to_owned(),
            });
        }
        if estimated_tokens > self.max_tokens {
            return Err(TriageError::TokenBudgetExceeded {
                estimated_tokens,
                limit: self.max_tokens,
                endpoint_kind: self.kind.as_str().to_owned(),
            });
        }
        Ok(())
    }

    /// Produces a Rust-grounded `RuntimePolicyAttestation` consumed by `ikshaka-policy`.
    pub fn runtime_attestation(
        &self,
        stage1_confidence: Option<f64>,
        system1_degraded: bool,
        tenant_scope: impl Into<String>,
    ) -> RuntimePolicyAttestation {
        RuntimePolicyAttestation {
            stage1_calibrated: self.calibrated,
            stage1_confidence,
            system1_degraded,
            tenant_scope: tenant_scope.into(),
        }
    }
}

fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(v4)) => v4.is_loopback(),
        Some(url::Host::Ipv6(v6)) => v6.is_loopback(),
        Some(url::Host::Domain(dom)) => dom.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

fn is_imds_or_unspecified(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let n = u32::from(v4);
            (n >> 24) == 0 || (n >> 16) == 0xa9fe || (n >> 28) == 0xe || (n >> 28) == 0xf
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_imds_or_unspecified(IpAddr::V4(mapped));
            }
            let segs = v6.segments();
            v6.is_unspecified() || (segs[0] & 0xffc0) == 0xfe80 || (segs[0] & 0xff00) == 0xff00
        }
    }
}
