use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ikshaka_core::{ApprovalRequest, ApprovalTicket, ArtifactManifest, RedactionState, sha256_hex};
use ikshaka_policy::{
    HybridEgressGate, PolicyApprovalGate, SecretScrubber, SessionPseudonymizer,
    resolve_and_pin_socket_addr, verify_no_residual_leaks,
};
use ikshaka_storage::{AuditPayload, SqliteStore};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};
use systemone_core::{
    Answer, EntryType, ModelCard, NoulCriteria, Question, Questions, SystemOneRequest,
    SystemOneResult, Usage, choice, noul,
};
use url::Url;
use zeroize::Zeroizing;

use crate::DeploymentTopology;
use crate::condenser::{CondensedWindow, estimate_tokens, verify_no_hybrid_egress_leaks};
use crate::error::TriageError;
use crate::profile::{
    System1DangerZone, System1EndpointKind, System1EndpointProfile, System1Primitive,
    System1TransportConfig, is_blocked_ssrf_ip, is_loopback_url, is_rfc1918_or_ula, normalize_ip,
};

const TRIAGE_QUESTION_NAME: &str = "triage_verdict";
const SUSPICIOUS_QUESTION_NAME: &str = "is_suspicious";
const BOX_QUESTION_NAME: &str = "region";
const INSUFFICIENT_LABEL: &str = "insufficient";
const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 15;
const DEFAULT_HTTP_CONNECT_TIMEOUT_SECS: u64 = 5;
const MAX_RESPONSE_BODY_BYTES: usize = 4 * 1024 * 1024;

const HEADER_DANGER_ZONE_IMAGES: &str = "typesafe-danger-zone-images";
const HEADER_DANGER_ZONE_LONG_CTX: &str = "typesafe-danger-zone-long-context";

/// Custom DNS lookup hook for deterministic DNS-rebinding and socket pinning verification.
pub type DnsLookupFn = Arc<dyn Fn(&str) -> Result<Vec<SocketAddr>, TriageError> + Send + Sync>;

#[derive(Clone)]
struct PolicyDnsResolver {
    topology: DeploymentTopology,
    is_loopback_target: bool,
    base_url: Url,
    custom_lookup: Option<DnsLookupFn>,
}

impl PolicyDnsResolver {
    fn new(
        topology: DeploymentTopology,
        base_url: Url,
        custom_lookup: Option<DnsLookupFn>,
    ) -> Self {
        let is_loopback_target = is_loopback_url(&base_url);
        Self {
            topology,
            is_loopback_target,
            base_url,
            custom_lookup,
        }
    }

    fn resolve_and_validate(&self, addrs: &[SocketAddr]) -> Result<SocketAddr, TriageError> {
        if addrs.is_empty() {
            return Err(TriageError::Transport(
                "DNS resolution returned zero addresses".to_owned(),
            ));
        }
        if self.is_loopback_target {
            for addr in addrs {
                if !normalize_ip(addr.ip()).is_loopback() {
                    return Err(TriageError::PolicyViolation {
                        rule: "triage.dns_rebinding_loopback_mismatch".to_owned(),
                        reason: format!(
                            "loopback host resolved to non-loopback address `{}`",
                            addr.ip()
                        ),
                    });
                }
            }
            return Ok(addrs
                .iter()
                .copied()
                .find(|addr| addr.is_ipv4())
                .unwrap_or(addrs[0]));
        }

        match self.topology {
            DeploymentTopology::OnPremAirGapped => {
                for addr in addrs {
                    let ip = addr.ip();
                    if is_blocked_ssrf_ip(ip)
                        || normalize_ip(ip).is_loopback()
                        || !is_rfc1918_or_ula(ip)
                    {
                        return Err(TriageError::PolicyViolation {
                            rule: "triage.dns_rebinding_airgap_denied".to_owned(),
                            reason: format!(
                                "OnPremAirGapped forbids DNS resolution to non-RFC1918/non-ULA or blocked IP `{ip}`"
                            ),
                        });
                    }
                }
                Ok(addrs[0])
            }
            DeploymentTopology::HybridEdgeCloud => {
                for addr in addrs {
                    let ip = addr.ip();
                    if is_blocked_ssrf_ip(ip)
                        || normalize_ip(ip).is_loopback()
                        || is_rfc1918_or_ula(ip)
                    {
                        return Err(TriageError::PolicyViolation {
                            rule: "triage.dns_rebinding_hybrid_denied".to_owned(),
                            reason: format!(
                                "HybridEdgeCloud forbids DNS resolution to internal/SSRF IP `{ip}`"
                            ),
                        });
                    }
                }
                Ok(resolve_and_pin_socket_addr(&self.base_url, addrs)?)
            }
        }
    }
}

impl Resolve for PolicyDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let this = self.clone();
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs = if let Some(lookup) = &this.custom_lookup {
                lookup(&host)?
            } else {
                tokio::net::lookup_host((host.as_str(), 0))
                    .await
                    .map_err(|e| TriageError::Transport(format!("DNS lookup `{host}`: {e}")))?
                    .collect()
            };
            let pinned = this.resolve_and_validate(&addrs)?;
            let iter: Addrs = Box::new(std::iter::once(pinned));
            Ok(iter)
        })
    }
}

/// Validated, optionally temperature-calibrated result decoded from `POST /v1/systemone`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct System1Evaluation {
    pub model_id: String,
    pub outcome_label: String,
    pub confidence: f64,
    pub calibrated_confidence: f64,
    pub probabilities: BTreeMap<String, f64>,
    pub noul_suspicious: Option<f64>,
    pub score_value: Option<f64>,
    pub request_id: Option<String>,
    pub prompt_sha256: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub used_insufficient_fallback: bool,
}

/// Validated normalized (`0.0..=1.0`) bounding box returned by TypeSafe `box` queries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoxRegion {
    pub x_min: f64,
    pub y_min: f64,
    pub x_max: f64,
    pub y_max: f64,
    pub label: Option<String>,
    pub confidence: f64,
}

/// Policy-gated `Box` image evaluation request requiring OCR/EXIF strip + `AllowOnce` approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxImageRequest {
    pub artifact: ArtifactManifest,
    pub ocr_redacted_and_exif_stripped: bool,
    pub sanitized_image_data: String,
    pub instructions: String,
    #[serde(default)]
    pub tenant_scope: String,
}

/// Validated response decoded from a gated `Box` `POST /v1/systemone` call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoxImageEvaluation {
    pub model_id: String,
    pub boxes: Vec<BoxRegion>,
    pub confidence: f64,
    pub request_id: Option<String>,
    pub prompt_sha256: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

/// Pure-Rust BYO `POST /v1/systemone` + `GET /v1/models` HTTP/HTTPS/UDS client using `rustls` (`ring`).
pub struct System1Client {
    profile: System1EndpointProfile,
    danger_zone: System1DangerZone,
    http: reqwest::Client,
    base_url: Url,
    bearer_token: Option<Zeroizing<String>>,
    approval_gate: Option<Arc<PolicyApprovalGate>>,
    hybrid_gate: Option<Arc<HybridEgressGate>>,
    sqlite: Option<Arc<SqliteStore>>,
}

impl fmt::Debug for System1Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("System1Client")
            .field("profile", &self.profile)
            .field("danger_zone", &self.danger_zone)
            .field("base_url", &self.base_url.as_str())
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("has_approval_gate", &self.approval_gate.is_some())
            .field("has_hybrid_gate", &self.hybrid_gate.is_some())
            .field("has_sqlite", &self.sqlite.is_some())
            .finish()
    }
}

impl System1Client {
    /// Constructs a validated `System1Client` pinned to `rustls` `ring` provider (zero `aws-lc-rs`/`openssl`).
    pub fn new(
        profile: System1EndpointProfile,
        bearer_token: Option<Zeroizing<String>>,
    ) -> Result<Self, TriageError> {
        Self::new_with_danger_zone(profile, bearer_token, System1DangerZone::default())
    }

    /// Constructs a validated `System1Client` with explicit TypeSafe danger-zone opt-ins.
    pub fn new_with_danger_zone(
        profile: System1EndpointProfile,
        bearer_token: Option<Zeroizing<String>>,
        danger_zone: System1DangerZone,
    ) -> Result<Self, TriageError> {
        Self::new_with_dns_lookup(profile, bearer_token, danger_zone, None)
    }

    /// Constructs a validated `System1Client` with explicit danger-zone opt-ins and an
    /// optional DNS lookup hook routed through `PolicyDnsResolver`.
    pub fn new_with_dns_lookup(
        profile: System1EndpointProfile,
        bearer_token: Option<Zeroizing<String>>,
        danger_zone: System1DangerZone,
        dns_lookup: Option<DnsLookupFn>,
    ) -> Result<Self, TriageError> {
        profile.validate_with_danger_zone(danger_zone)?;

        let provider = ensure_ring_crypto_provider();
        let roots = build_root_store(&profile)?;
        let mut tls_config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| TriageError::Transport(format!("rustls protocol versions: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        let builder = reqwest::Client::builder()
            .tls_backend_preconfigured(tls_config)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(DEFAULT_HTTP_CONNECT_TIMEOUT_SECS))
            .timeout(Duration::from_secs(DEFAULT_HTTP_TIMEOUT_SECS));

        let (builder, base_url) = match &profile.transport {
            System1TransportConfig::HttpUrl(raw) => {
                let mut u = Url::parse(raw).map_err(|e| TriageError::Validation {
                    field: "transport.http_url".to_owned(),
                    reason: e.to_string(),
                })?;
                if !u.path().ends_with('/') {
                    let path = format!("{}/", u.path().trim_end_matches('/'));
                    u.set_path(&path);
                }
                let resolver = PolicyDnsResolver::new(profile.topology, u.clone(), dns_lookup);
                (builder.dns_resolver(Arc::new(resolver)), u)
            }
            System1TransportConfig::UnixSocket(path) => {
                #[cfg(unix)]
                {
                    let _ = dns_lookup;
                    verify_unix_socket_mode(path)?;
                    let u = Url::parse("http://localhost/").expect("static UDS base URL");
                    (builder.unix_socket(path.as_path()), u)
                }
                #[cfg(not(unix))]
                {
                    let _ = (builder, path, dns_lookup);
                    return Err(TriageError::Transport(
                        "UnixSocket transport is only supported on Unix platforms".to_owned(),
                    ));
                }
            }
        };

        let http = builder
            .build()
            .map_err(|e| TriageError::Transport(format!("build reqwest client: {e}")))?;

        Ok(Self {
            profile,
            danger_zone,
            http,
            base_url,
            bearer_token,
            approval_gate: None,
            hybrid_gate: None,
            sqlite: None,
        })
    }

    /// Attaches a `PolicyApprovalGate` for single-use `AllowOnce` `Box` image authorization.
    pub fn with_approval_gate(mut self, gate: Arc<PolicyApprovalGate>) -> Self {
        self.approval_gate = Some(gate);
        self
    }

    /// Attaches a `HybridEgressGate` for artifact/image egress verification.
    pub fn with_hybrid_gate(mut self, gate: Arc<HybridEgressGate>) -> Self {
        self.hybrid_gate = Some(gate);
        self
    }

    /// Attaches `SqliteStore` to record hash-chained `HybridEgressAttestation` audit entries.
    pub fn with_sqlite(mut self, sqlite: Arc<SqliteStore>) -> Self {
        self.sqlite = Some(sqlite);
        self
    }

    /// Enables or disables `danger_zone_images` after verifying `Box` primitive support.
    pub fn with_danger_zone_images(mut self, enabled: bool) -> Result<Self, TriageError> {
        let updated = System1DangerZone {
            danger_zone_images: enabled,
            ..self.danger_zone
        };
        self.profile.validate_with_danger_zone(updated)?;
        self.danger_zone = updated;
        Ok(self)
    }

    /// Returns the endpoint capability and security profile.
    pub fn profile(&self) -> &System1EndpointProfile {
        &self.profile
    }

    /// Returns configured TypeSafe danger-zone flags.
    pub fn danger_zone(&self) -> System1DangerZone {
        self.danger_zone
    }

    /// Queries `GET /v1/models` on the BYO System-1 endpoint.
    pub async fn fetch_models(&self) -> Result<Vec<ModelCard>, TriageError> {
        self.check_transport_ready()?;
        let url = self
            .base_url
            .join("v1/models")
            .map_err(|e| TriageError::Transport(format!("build models URL: {e}")))?;
        let mut req = self.http.get(url);
        if let Some(headers) = self.auth_headers(false)? {
            req = req.headers(headers);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| TriageError::Transport(format!("GET /v1/models failed: {e}")))?;
        let status = resp.status().as_u16();
        let text = read_bounded_response_text(resp, "/v1/models").await?;
        if !(200..300).contains(&status) {
            return Err(TriageError::remote_status_capped(status, &text));
        }
        let models: Vec<ModelCard> = serde_json::from_str(&text)?;
        Ok(models)
    }

    /// Builds a capability-checked `systemone_core::SystemOneRequest` for `window`,
    /// always including an explicit `"insufficient"` option (`ST1-T1`).
    pub fn build_triage_request(
        &self,
        window: &CondensedWindow,
        include_noul: bool,
    ) -> Result<SystemOneRequest, TriageError> {
        let mut questions = Questions::new();
        let choice_q = choice(
            EntryType::from(
                "Classify this SOC entity-graph telemetry window into exactly one triage verdict.",
            ),
            [
                (
                    "benign",
                    Some(EntryType::from(
                        "Routine expected activity with no malicious indicators",
                    )),
                ),
                (
                    "immediate_containment",
                    Some(EntryType::from(
                        "High-confidence active attack eligible for low-blast TTL containment",
                    )),
                ),
                (
                    "escalate_stage2",
                    Some(EntryType::from(
                        "Suspicious or multi-hop activity requiring deep Stage 2 investigation",
                    )),
                ),
                (
                    INSUFFICIENT_LABEL,
                    Some(EntryType::from(
                        "Evidence is ambiguous or insufficient for a confident classification",
                    )),
                ),
            ],
        );
        self.profile
            .validate_request_capabilities_with_danger_zone(
                System1Primitive::Choice,
                4,
                window.estimated_tokens,
                self.danger_zone,
            )?;
        questions.insert(TRIAGE_QUESTION_NAME.to_owned(), choice_q);

        if include_noul {
            self.profile
                .validate_request_capabilities_with_danger_zone(
                    System1Primitive::Noul,
                    0,
                    window.estimated_tokens,
                    self.danger_zone,
                )?;
            let noul_q = noul(
                EntryType::from(
                    "Does the telemetry window exhibit malicious or suspicious behavior?",
                ),
                Some(NoulCriteria {
                    is_true: Some(EntryType::from(
                        "Indicators of C2, lateral movement, or exploitation",
                    )),
                    is_false: Some(EntryType::from("Normal baseline host or network behavior")),
                }),
            );
            questions.insert(SUSPICIOUS_QUESTION_NAME.to_owned(), noul_q);
        }

        Ok(SystemOneRequest {
            state: EntryType::from(window.framed_telemetry.clone()),
            questions,
            model: Some(self.profile.model_id.clone()),
        })
    }

    /// Evaluates a `CondensedWindow` over `POST /v1/systemone`, guarding Hybrid scrubbing,
    /// prompt integrity, capabilities, and calibration.
    pub async fn evaluate_window(
        &self,
        window: &CondensedWindow,
    ) -> Result<System1Evaluation, TriageError> {
        if self.profile.must_scrub_pii() && window.redaction_state != RedactionState::PiiScrubbed {
            return Err(TriageError::PolicyViolation {
                rule: "triage.hybrid_pii_scrub_required".to_owned(),
                reason: "RawLocal CondensedWindow cannot be sent to Hybrid/remote System-1"
                    .to_owned(),
            });
        }
        let expected_sha = sha256_hex(window.framed_telemetry.as_bytes());
        if window.prompt_sha256 != expected_sha {
            return Err(TriageError::Validation {
                field: "prompt_sha256".to_owned(),
                reason: "CondensedWindow prompt_sha256 does not match framed_telemetry".to_owned(),
            });
        }

        let include_noul = self
            .profile
            .supported_primitives
            .contains(&System1Primitive::Noul);
        let req = self.build_triage_request(window, include_noul)?;
        self.evaluate_raw_request(&req, window.estimated_tokens, &window.prompt_sha256)
            .await
    }

    /// Enforces pre-dispatch capability checks and Hybrid body leak checks for an arbitrary
    /// `SystemOneRequest` and posts it to `POST /v1/systemone`.
    pub async fn evaluate_raw_request(
        &self,
        request: &SystemOneRequest,
        estimated_tokens: usize,
        _prompt_sha256: &str,
    ) -> Result<System1Evaluation, TriageError> {
        self.check_transport_ready()?;
        if request.questions.is_empty() {
            return Err(TriageError::Validation {
                field: "questions".to_owned(),
                reason: "SystemOneRequest must contain at least one question".to_owned(),
            });
        }
        let body_json = serde_json::to_string(request)?;
        let effective_tokens = estimated_tokens.max(estimate_tokens(&body_json));

        for question in request.questions.values() {
            match question {
                Question::Noul { .. } => {
                    self.profile
                        .validate_request_capabilities_with_danger_zone(
                            System1Primitive::Noul,
                            0,
                            effective_tokens,
                            self.danger_zone,
                        )?;
                }
                Question::Choice { criteria, .. } => {
                    self.profile
                        .validate_request_capabilities_with_danger_zone(
                            System1Primitive::Choice,
                            criteria.len(),
                            effective_tokens,
                            self.danger_zone,
                        )?;
                }
                Question::Score { criteria, .. } => {
                    self.profile
                        .validate_request_capabilities_with_danger_zone(
                            System1Primitive::Score,
                            criteria.len(),
                            effective_tokens,
                            self.danger_zone,
                        )?;
                }
            }
        }

        if self.profile.must_scrub_pii() {
            verify_no_residual_leaks(&body_json)?;
            verify_no_hybrid_egress_leaks(&body_json)?;
        }

        let audit_sha = sha256_hex(body_json.as_bytes());
        self.record_hybrid_audit(&audit_sha, effective_tokens)?;

        let (status, request_id, resp_body) = self.post_systemone_json(body_json, false).await?;
        if !(200..300).contains(&status) {
            return Err(TriageError::remote_status_capped(status, &resp_body));
        }

        let parsed: SystemOneResult<BTreeMap<String, Answer>> = serde_json::from_str(&resp_body)?;
        decode_systemone_result(parsed, &self.profile, request_id, audit_sha)
    }

    /// Executes a policy-gated `Box` image query over `POST /v1/systemone`, requiring BOTH
    /// `danger_zone_images == true` AND a single-use `AllowOnce` `ApprovalTicket` consumed
    /// via `PolicyApprovalGate` plus OCR/EXIF redaction and residual leak verification.
    pub async fn evaluate_box_image(
        &self,
        request: &BoxImageRequest,
        approval_request: Option<&ApprovalRequest>,
        approval_ticket: Option<&ApprovalTicket>,
    ) -> Result<BoxImageEvaluation, TriageError> {
        self.check_transport_ready()?;
        if request.instructions.trim().is_empty() {
            return Err(TriageError::Validation {
                field: "instructions".to_owned(),
                reason: "Box image instructions must not be empty".to_owned(),
            });
        }
        if request.sanitized_image_data.trim().is_empty() {
            return Err(TriageError::Validation {
                field: "sanitized_image_data".to_owned(),
                reason: "Box image payload must not be empty".to_owned(),
            });
        }

        let owned_gate;
        let gate: &HybridEgressGate = if let Some(hg) = &self.hybrid_gate {
            hg
        } else if let Some(ag) = &self.approval_gate {
            owned_gate = HybridEgressGate::new(ag.clone());
            &owned_gate
        } else {
            return Err(TriageError::PolicyViolation {
                rule: "triage.box_approval_gate_required".to_owned(),
                reason:
                    "PolicyApprovalGate or HybridEgressGate is required before Box image egress"
                        .to_owned(),
            });
        };

        let (scrubbed_instructions, scrubbed_image_data) = if self.profile.must_scrub_pii() {
            let scrubber = SecretScrubber::default();
            let mut pseudo = SessionPseudonymizer::new()?;
            let (instr, _) = scrubber.scrub_with_pseudonymizer(&request.instructions, &mut pseudo);
            let img = if is_pure_base64_image_data_uri(&request.sanitized_image_data) {
                request.sanitized_image_data.clone()
            } else {
                scrubber
                    .scrub_with_pseudonymizer(&request.sanitized_image_data, &mut pseudo)
                    .0
            };
            (instr, img)
        } else {
            (
                request.instructions.clone(),
                request.sanitized_image_data.clone(),
            )
        };

        let payload = serde_json::json!({
            "model": self.profile.model_id,
            "state": scrubbed_image_data,
            "questions": {
                BOX_QUESTION_NAME: {
                    "type": "box",
                    "instructions": scrubbed_instructions,
                }
            }
        });
        let body_json = serde_json::to_string(&payload)?;
        let est_tokens = estimate_tokens(&body_json);
        self.profile
            .validate_request_capabilities_with_danger_zone(
                System1Primitive::Box,
                0,
                est_tokens,
                self.danger_zone,
            )?;

        // Run body leak checks BEFORE consuming single-use AllowOnce approval ticket.
        verify_no_residual_leaks(&body_json)?;
        if self.profile.must_scrub_pii() {
            verify_no_hybrid_egress_leaks(&body_json)?;
        }

        gate.validate_hybrid_artifact_egress(
            &request.artifact,
            approval_request,
            approval_ticket,
            request.ocr_redacted_and_exif_stripped,
        )?;

        let prompt_sha256 = sha256_hex(body_json.as_bytes());
        self.record_hybrid_audit(&prompt_sha256, est_tokens)?;

        let (status, request_id, resp_body) = self.post_systemone_json(body_json, true).await?;
        if !(200..300).contains(&status) {
            return Err(TriageError::remote_status_capped(status, &resp_body));
        }

        decode_box_response(&resp_body, request_id, prompt_sha256)
    }

    async fn post_systemone_json(
        &self,
        body_json: String,
        include_images_header: bool,
    ) -> Result<(u16, Option<String>, String), TriageError> {
        let url = self
            .base_url
            .join("v1/systemone")
            .map_err(|e| TriageError::Transport(format!("build systemone URL: {e}")))?;
        let mut req_builder = self
            .http
            .post(url)
            .header(CONTENT_TYPE, "application/json")
            .body(body_json);
        if let Some(headers) = self.auth_headers(include_images_header)? {
            req_builder = req_builder.headers(headers);
        }

        let resp = req_builder
            .send()
            .await
            .map_err(|e| TriageError::Transport(format!("POST /v1/systemone failed: {e}")))?;
        let status = resp.status().as_u16();
        let request_id = resp
            .headers()
            .get("x-typesafe-request-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body = read_bounded_response_text(resp, "/v1/systemone").await?;
        Ok((status, request_id, body))
    }

    fn auth_headers(&self, include_images_header: bool) -> Result<Option<HeaderMap>, TriageError> {
        let mut headers = HeaderMap::new();
        if let Some(token) = &self.bearer_token {
            let value =
                HeaderValue::from_str(&format!("Bearer {}", token.as_str())).map_err(|_| {
                    TriageError::Validation {
                        field: "bearer_token".to_owned(),
                        reason: "token contains invalid HTTP header bytes".to_owned(),
                    }
                })?;
            headers.insert(AUTHORIZATION, value);
        }
        if include_images_header && self.danger_zone.danger_zone_images {
            headers.insert(
                HeaderName::from_static(HEADER_DANGER_ZONE_IMAGES),
                HeaderValue::from_static("true"),
            );
        }
        if self.profile.kind == System1EndpointKind::CloudJev
            && self.danger_zone.danger_zone_long_context
        {
            headers.insert(
                HeaderName::from_static(HEADER_DANGER_ZONE_LONG_CTX),
                HeaderValue::from_static("true"),
            );
        }
        if headers.is_empty() {
            Ok(None)
        } else {
            Ok(Some(headers))
        }
    }

    fn check_transport_ready(&self) -> Result<(), TriageError> {
        match &self.profile.transport {
            System1TransportConfig::HttpUrl(_) => Ok(()),
            System1TransportConfig::UnixSocket(path) => {
                #[cfg(unix)]
                {
                    verify_unix_socket_mode(path)
                }
                #[cfg(not(unix))]
                {
                    let _ = path;
                    Err(TriageError::Transport(
                        "UnixSocket transport is only supported on Unix platforms".to_owned(),
                    ))
                }
            }
        }
    }

    fn record_hybrid_audit(
        &self,
        request_sha256: &str,
        token_count: usize,
    ) -> Result<(), TriageError> {
        let Some(store) = &self.sqlite else {
            return Ok(());
        };
        if !self.profile.must_scrub_pii() {
            return Ok(());
        }
        let destination_host = match &self.profile.transport {
            System1TransportConfig::HttpUrl(_) => self
                .base_url
                .host_str()
                .unwrap_or("unknown")
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned(),
            System1TransportConfig::UnixSocket(path) => format!("uds:{}", path.display()),
        };
        store.append_audit_entry(&AuditPayload::HybridEgressAttestation {
            request_sha256: request_sha256.to_owned(),
            destination_host,
            token_count: u64::try_from(token_count).unwrap_or(u64::MAX),
            redaction_state: RedactionState::PiiScrubbed,
        })?;
        Ok(())
    }
}

#[cfg(unix)]
fn verify_unix_socket_mode(path: &std::path::Path) -> Result<(), TriageError> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    let link_meta = std::fs::symlink_metadata(path).map_err(|e| {
        TriageError::Transport(format!(
            "failed to stat Unix socket `{}`: {e}",
            path.display()
        ))
    })?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_socket() {
        return Err(TriageError::PolicyViolation {
            rule: "triage.uds_invalid_type".to_owned(),
            reason: format!(
                "Unix socket path `{}` must be a non-symlink Unix socket",
                path.display()
            ),
        });
    }
    let mode = link_meta.permissions().mode() & 0o777;
    if mode != 0o600 {
        return Err(TriageError::PolicyViolation {
            rule: "triage.uds_insecure_mode".to_owned(),
            reason: format!(
                "Unix socket `{}` has mode {mode:04o}; expected 0600",
                path.display()
            ),
        });
    }
    Ok(())
}

async fn read_bounded_response_text(
    mut resp: reqwest::Response,
    label: &str,
) -> Result<String, TriageError> {
    if let Some(len) = resp.content_length()
        && len > MAX_RESPONSE_BODY_BYTES as u64
    {
        return Err(TriageError::Transport(format!(
            "{label} response Content-Length {len} exceeds {} byte limit",
            MAX_RESPONSE_BODY_BYTES
        )));
    }
    let mut buf = Vec::with_capacity(
        usize::try_from(resp.content_length().unwrap_or(0))
            .unwrap_or(0)
            .min(MAX_RESPONSE_BODY_BYTES),
    );
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| TriageError::Transport(format!("read {label} body chunk: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_RESPONSE_BODY_BYTES {
            return Err(TriageError::Transport(format!(
                "{label} response body exceeded {} byte limit",
                MAX_RESPONSE_BODY_BYTES
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf)
        .map_err(|e| TriageError::InvalidResponse(format!("{label} body is invalid UTF-8: {e}")))
}

fn is_pure_base64_image_data_uri(value: &str) -> bool {
    let trimmed = value.trim();
    let Some(rest) = trimmed.strip_prefix("data:image/") else {
        return false;
    };
    let Some((subtype, b64)) = rest.split_once(";base64,") else {
        return false;
    };
    !subtype.is_empty()
        && subtype
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        && !b64.is_empty()
        && b64
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

fn ensure_ring_crypto_provider() -> Arc<CryptoProvider> {
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let _ = provider.clone().install_default();
    Arc::new(provider)
}

fn build_root_store(profile: &System1EndpointProfile) -> Result<RootCertStore, TriageError> {
    if let Some(ca_pem) = &profile.custom_ca_pem {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(ca_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| TriageError::Transport(format!("invalid custom CA PEM: {e}")))?;
        if certs.is_empty() {
            return Err(TriageError::Validation {
                field: "custom_ca_pem".to_owned(),
                reason: "must contain at least one X.509 certificate".to_owned(),
            });
        }
        let mut store = RootCertStore::empty();
        let (added, ignored) = store.add_parsable_certificates(certs);
        if added == 0 {
            return Err(TriageError::Transport(format!(
                "failed to load custom CA certificate into RootCertStore (ignored={ignored})"
            )));
        }
        Ok(store)
    } else {
        Ok(RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        ))
    }
}

fn decode_systemone_result(
    parsed: SystemOneResult<BTreeMap<String, Answer>>,
    profile: &System1EndpointProfile,
    request_id: Option<String>,
    prompt_sha256: String,
) -> Result<System1Evaluation, TriageError> {
    if parsed.answers.is_empty() {
        return Err(TriageError::InvalidResponse(
            "response contained zero answers".to_owned(),
        ));
    }

    for (q_name, ans) in &parsed.answers {
        validate_answer_floats(q_name, ans)?;
    }

    let noul_suspicious = match parsed.answers.get(SUSPICIOUS_QUESTION_NAME) {
        Some(Answer::Noul(nr)) => Some(nr.noul),
        _ => None,
    };

    let primary = parsed
        .answers
        .get(TRIAGE_QUESTION_NAME)
        .or_else(|| parsed.answers.values().next())
        .ok_or_else(|| TriageError::InvalidResponse("missing primary answer".to_owned()))?;

    match primary {
        Answer::Choice(choice_resp) => {
            if choice_resp.choice.trim().is_empty() {
                return Err(TriageError::InvalidResponse(
                    "choice answer missing selected label".to_owned(),
                ));
            }
            if choice_resp.probabilities.is_empty() {
                return Err(TriageError::InvalidResponse(
                    "choice answer missing probability map".to_owned(),
                ));
            }
            if !choice_resp.probabilities.contains_key(&choice_resp.choice) {
                return Err(TriageError::InvalidResponse(format!(
                    "choice answer selected label `{}` missing from probabilities",
                    choice_resp.choice
                )));
            }
            let calibrated_probs = apply_temperature_scaling(
                &choice_resp.probabilities,
                profile.calibration_temperature,
            )?;
            let calibrated_conf = calibrated_probs
                .get(&choice_resp.choice)
                .copied()
                .ok_or_else(|| {
                    TriageError::InvalidResponse(format!(
                        "calibrated probability map missing selected label `{}`",
                        choice_resp.choice
                    ))
                })?
                .clamp(0.0, 1.0);
            let used_insufficient_fallback = choice_resp.choice == INSUFFICIENT_LABEL;
            Ok(System1Evaluation {
                model_id: parsed.model,
                outcome_label: choice_resp.choice.clone(),
                confidence: choice_resp.confidence,
                calibrated_confidence: calibrated_conf,
                probabilities: calibrated_probs,
                noul_suspicious,
                score_value: None,
                request_id,
                prompt_sha256,
                input_tokens: parsed.usage.input_tokens,
                output_tokens: parsed.usage.output_tokens,
                used_insufficient_fallback,
            })
        }
        Answer::Noul(nr) => {
            let mut raw_probs = BTreeMap::new();
            raw_probs.insert("true".to_owned(), nr.noul);
            raw_probs.insert("false".to_owned(), (1.0 - nr.noul).clamp(0.0, 1.0));
            let calibrated_probs =
                apply_temperature_scaling(&raw_probs, profile.calibration_temperature)?;
            let p_true = calibrated_probs.get("true").copied().unwrap_or(nr.noul);
            let p_false = calibrated_probs
                .get("false")
                .copied()
                .unwrap_or(1.0 - nr.noul);
            let label = if p_true >= 0.5 {
                "escalate_stage2".to_owned()
            } else {
                "benign".to_owned()
            };
            let raw_conf = if nr.noul >= 0.5 {
                nr.noul
            } else {
                1.0 - nr.noul
            };
            let calibrated_conf = if p_true >= 0.5 { p_true } else { p_false }.clamp(0.0, 1.0);
            Ok(System1Evaluation {
                model_id: parsed.model,
                outcome_label: label,
                confidence: raw_conf,
                calibrated_confidence: calibrated_conf,
                probabilities: calibrated_probs,
                noul_suspicious: Some(nr.noul),
                score_value: None,
                request_id,
                prompt_sha256,
                input_tokens: parsed.usage.input_tokens,
                output_tokens: parsed.usage.output_tokens,
                used_insufficient_fallback: false,
            })
        }
        Answer::Score(sr) => {
            let calibrated_probs =
                apply_temperature_scaling(&sr.probabilities, profile.calibration_temperature)?;
            let calibrated_conf = calibrated_probs
                .values()
                .copied()
                .fold(0.0_f64, f64::max)
                .max(if profile.calibration_temperature.is_none() {
                    sr.confidence
                } else {
                    0.0
                })
                .clamp(0.0, 1.0);
            let label = if sr.score >= 0.5 {
                "escalate_stage2".to_owned()
            } else {
                "benign".to_owned()
            };
            Ok(System1Evaluation {
                model_id: parsed.model,
                outcome_label: label,
                confidence: sr.confidence,
                calibrated_confidence: if calibrated_probs.is_empty() {
                    sr.confidence
                } else {
                    calibrated_conf
                },
                probabilities: calibrated_probs,
                noul_suspicious,
                score_value: Some(sr.score),
                request_id,
                prompt_sha256,
                input_tokens: parsed.usage.input_tokens,
                output_tokens: parsed.usage.output_tokens,
                used_insufficient_fallback: false,
            })
        }
    }
}

#[derive(Deserialize)]
struct BoxWireResult {
    model: String,
    answers: BTreeMap<String, BoxWireAnswer>,
    #[serde(default = "default_usage")]
    usage: Usage,
}

fn default_usage() -> Usage {
    Usage {
        input_tokens: 0,
        output_tokens: 0,
    }
}

#[derive(Deserialize)]
struct BoxWireAnswer {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    boxes: Vec<BoxWireRegion>,
    confidence: f64,
}

#[derive(Deserialize)]
struct BoxWireRegion {
    x_min: f64,
    y_min: f64,
    x_max: f64,
    y_max: f64,
    label: Option<String>,
    confidence: f64,
}

fn decode_box_response(
    body: &str,
    request_id: Option<String>,
    prompt_sha256: String,
) -> Result<BoxImageEvaluation, TriageError> {
    let parsed: BoxWireResult = serde_json::from_str(body)?;
    let ans = parsed
        .answers
        .get(BOX_QUESTION_NAME)
        .or_else(|| parsed.answers.values().next())
        .ok_or_else(|| TriageError::InvalidResponse("missing box answer".to_owned()))?;
    if ans.kind != "box" {
        return Err(TriageError::InvalidResponse(format!(
            "expected `box` answer type, got `{}`",
            ans.kind
        )));
    }
    validate_unit_prob("box.confidence", ans.confidence)?;
    if ans.boxes.is_empty() {
        return Err(TriageError::InvalidResponse(
            "box answer returned zero regions".to_owned(),
        ));
    }
    let mut regions = Vec::with_capacity(ans.boxes.len());
    for (idx, b) in ans.boxes.iter().enumerate() {
        validate_unit_prob(&format!("box[{idx}].x_min"), b.x_min)?;
        validate_unit_prob(&format!("box[{idx}].y_min"), b.y_min)?;
        validate_unit_prob(&format!("box[{idx}].x_max"), b.x_max)?;
        validate_unit_prob(&format!("box[{idx}].y_max"), b.y_max)?;
        validate_unit_prob(&format!("box[{idx}].confidence"), b.confidence)?;
        if b.x_min > b.x_max || b.y_min > b.y_max {
            return Err(TriageError::InvalidResponse(format!(
                "box[{idx}] has inverted coordinates"
            )));
        }
        regions.push(BoxRegion {
            x_min: b.x_min,
            y_min: b.y_min,
            x_max: b.x_max,
            y_max: b.y_max,
            label: b.label.clone(),
            confidence: b.confidence,
        });
    }
    Ok(BoxImageEvaluation {
        model_id: parsed.model,
        boxes: regions,
        confidence: ans.confidence,
        request_id,
        prompt_sha256,
        input_tokens: parsed.usage.input_tokens,
        output_tokens: parsed.usage.output_tokens,
    })
}

fn validate_answer_floats(name: &str, answer: &Answer) -> Result<(), TriageError> {
    match answer {
        Answer::Noul(nr) => validate_unit_prob(&format!("{name}.noul"), nr.noul),
        Answer::Choice(cr) => {
            validate_unit_prob(&format!("{name}.confidence"), cr.confidence)?;
            validate_probability_distribution(name, &cr.probabilities)?;
            if !cr.probabilities.is_empty() && !cr.probabilities.contains_key(&cr.choice) {
                return Err(TriageError::InvalidResponse(format!(
                    "choice `{name}` selected label `{}` missing from probabilities",
                    cr.choice
                )));
            }
            Ok(())
        }
        Answer::Score(sr) => {
            if !sr.score.is_finite() || sr.score < 0.0 {
                return Err(TriageError::InvalidResponse(format!(
                    "score `{name}.score` is non-finite or negative: {}",
                    sr.score
                )));
            }
            validate_unit_prob(&format!("{name}.confidence"), sr.confidence)?;
            validate_probability_distribution(name, &sr.probabilities)
        }
    }
}

fn validate_probability_distribution(
    name: &str,
    probs: &BTreeMap<String, f64>,
) -> Result<(), TriageError> {
    for (k, &v) in probs {
        validate_unit_prob(&format!("{name}.probabilities.{k}"), v)?;
    }
    if !probs.is_empty() {
        let sum: f64 = probs.values().copied().sum();
        if !sum.is_finite() || !(0.98..=1.02).contains(&sum) {
            return Err(TriageError::InvalidResponse(format!(
                "probability distribution `{name}.probabilities` sum {sum} must be within 0.98..=1.02"
            )));
        }
    }
    Ok(())
}

fn validate_unit_prob(field: &str, value: f64) -> Result<(), TriageError> {
    if !value.is_finite() || !(0.0..=1.0).contains(&value) {
        return Err(TriageError::InvalidResponse(format!(
            "probability `{field}` out of 0.0..=1.0 or non-finite: {value}"
        )));
    }
    Ok(())
}

fn apply_temperature_scaling(
    probs: &BTreeMap<String, f64>,
    temperature: Option<f64>,
) -> Result<BTreeMap<String, f64>, TriageError> {
    validate_probability_distribution("response", probs)?;
    let Some(temp) = temperature.filter(|t| t.is_finite() && *t > 0.0) else {
        return Ok(probs.clone());
    };
    if probs.is_empty() {
        return Ok(probs.clone());
    }
    let inv_t = 1.0 / temp;
    let mut scaled = BTreeMap::new();
    let mut total = 0.0_f64;
    for (k, &p) in probs {
        let clamped = p.max(1e-12);
        let s = clamped.powf(inv_t);
        if !s.is_finite() {
            return Err(TriageError::InvalidResponse(format!(
                "calibrated probability for `{k}` became non-finite"
            )));
        }
        total += s;
        scaled.insert(k.clone(), s);
    }
    if total <= 0.0 || !total.is_finite() {
        return Err(TriageError::InvalidResponse(format!(
            "temperature scaling normalization failed with total={total}"
        )));
    }
    for v in scaled.values_mut() {
        *v = (*v / total).clamp(0.0, 1.0);
    }
    validate_probability_distribution("calibrated", &scaled)?;
    Ok(scaled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temperature_scaling_fails_closed_on_nan_or_bad_sum() {
        let mut nan_probs = BTreeMap::new();
        nan_probs.insert("benign".to_owned(), f64::NAN);
        nan_probs.insert("insufficient".to_owned(), 0.5);
        assert!(matches!(
            apply_temperature_scaling(&nan_probs, Some(1.5)),
            Err(TriageError::InvalidResponse(_))
        ));

        let mut inf_probs = BTreeMap::new();
        inf_probs.insert("benign".to_owned(), f64::INFINITY);
        assert!(matches!(
            apply_temperature_scaling(&inf_probs, Some(1.5)),
            Err(TriageError::InvalidResponse(_))
        ));

        let mut zero_probs = BTreeMap::new();
        zero_probs.insert("benign".to_owned(), 0.0);
        zero_probs.insert("insufficient".to_owned(), 0.0);
        assert!(matches!(
            apply_temperature_scaling(&zero_probs, Some(1.5)),
            Err(TriageError::InvalidResponse(_))
        ));
    }
}
