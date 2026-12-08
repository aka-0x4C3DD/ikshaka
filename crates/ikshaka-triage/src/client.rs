use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};
use systemone_core::{
    Answer, EntryType, ModelCard, NoulCriteria, Question, Questions, SystemOneRequest,
    SystemOneResult, choice, noul,
};
use url::Url;
use zeroize::Zeroizing;

use crate::condenser::{CondensedWindow, estimate_tokens};
use crate::error::TriageError;
use crate::profile::{System1EndpointProfile, System1Primitive, System1TransportConfig};

const TRIAGE_QUESTION_NAME: &str = "triage_verdict";
const SUSPICIOUS_QUESTION_NAME: &str = "is_suspicious";
const INSUFFICIENT_LABEL: &str = "insufficient";
const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 15;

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

/// Pure-Rust BYO `POST /v1/systemone` + `GET /v1/models` HTTP/HTTPS/UDS client using `rustls` (`ring`).
pub struct System1Client {
    profile: System1EndpointProfile,
    http: reqwest::Client,
    base_url: Url,
    bearer_token: Option<Zeroizing<String>>,
}

impl System1Client {
    /// Constructs a validated `System1Client` pinned to `rustls` `ring` provider (zero `aws-lc-rs`/`openssl`).
    pub fn new(
        profile: System1EndpointProfile,
        bearer_token: Option<Zeroizing<String>>,
    ) -> Result<Self, TriageError> {
        profile.validate()?;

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
                (builder, u)
            }
            System1TransportConfig::UnixSocket(path) => {
                #[cfg(unix)]
                {
                    let u = Url::parse("http://localhost/").expect("static UDS base URL");
                    (builder.unix_socket(path.as_path()), u)
                }
                #[cfg(not(unix))]
                {
                    let _ = (builder, path);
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
            http,
            base_url,
            bearer_token,
        })
    }

    /// Returns the endpoint capability and security profile.
    pub fn profile(&self) -> &System1EndpointProfile {
        &self.profile
    }

    /// Queries `GET /v1/models` on the BYO System-1 endpoint.
    pub async fn fetch_models(&self) -> Result<Vec<ModelCard>, TriageError> {
        let url = self
            .base_url
            .join("v1/models")
            .map_err(|e| TriageError::Transport(format!("build models URL: {e}")))?;
        let mut req = self.http.get(url);
        if let Some(headers) = self.auth_headers()? {
            req = req.headers(headers);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| TriageError::Transport(format!("GET /v1/models failed: {e}")))?;
        let status = resp.status().as_u16();
        let text = resp
            .text()
            .await
            .map_err(|e| TriageError::Transport(format!("read /v1/models body: {e}")))?;
        if !(200..300).contains(&status) {
            return Err(TriageError::RemoteStatus { status, body: text });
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
        self.profile.validate_request_capabilities(
            System1Primitive::Choice,
            4,
            window.estimated_tokens,
        )?;
        questions.insert(TRIAGE_QUESTION_NAME.to_owned(), choice_q);

        if include_noul {
            self.profile.validate_request_capabilities(
                System1Primitive::Noul,
                0,
                window.estimated_tokens,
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

    /// Evaluates a `CondensedWindow` over `POST /v1/systemone`, guarding capabilities and calibration.
    pub async fn evaluate_window(
        &self,
        window: &CondensedWindow,
    ) -> Result<System1Evaluation, TriageError> {
        let include_noul = self
            .profile
            .supported_primitives
            .contains(&System1Primitive::Noul);
        let req = self.build_triage_request(window, include_noul)?;
        self.evaluate_raw_request(&req, window.estimated_tokens, &window.prompt_sha256)
            .await
    }

    /// Enforces pre-dispatch capability checks for an arbitrary `SystemOneRequest` and posts
    /// it to `POST /v1/systemone`.
    pub async fn evaluate_raw_request(
        &self,
        request: &SystemOneRequest,
        estimated_tokens: usize,
        prompt_sha256: &str,
    ) -> Result<System1Evaluation, TriageError> {
        if request.questions.is_empty() {
            return Err(TriageError::Validation {
                field: "questions".to_owned(),
                reason: "SystemOneRequest must contain at least one question".to_owned(),
            });
        }
        let state_str = match &request.state {
            serde_json::Value::String(s) => s.clone(),
            other => serde_json::to_string(other)?,
        };
        let effective_tokens = estimated_tokens.max(estimate_tokens(&state_str));

        for question in request.questions.values() {
            match question {
                Question::Noul { .. } => {
                    self.profile.validate_request_capabilities(
                        System1Primitive::Noul,
                        0,
                        effective_tokens,
                    )?;
                }
                Question::Choice { criteria, .. } => {
                    self.profile.validate_request_capabilities(
                        System1Primitive::Choice,
                        criteria.len(),
                        effective_tokens,
                    )?;
                }
                Question::Score { criteria, .. } => {
                    self.profile.validate_request_capabilities(
                        System1Primitive::Score,
                        criteria.len(),
                        effective_tokens,
                    )?;
                }
            }
        }

        let url = self
            .base_url
            .join("v1/systemone")
            .map_err(|e| TriageError::Transport(format!("build systemone URL: {e}")))?;
        let mut req_builder = self.http.post(url).json(request);
        if let Some(headers) = self.auth_headers()? {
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
        let body = resp
            .text()
            .await
            .map_err(|e| TriageError::Transport(format!("read /v1/systemone body: {e}")))?;
        if !(200..300).contains(&status) {
            return Err(TriageError::RemoteStatus { status, body });
        }

        let parsed: SystemOneResult<BTreeMap<String, Answer>> = serde_json::from_str(&body)?;
        decode_systemone_result(parsed, &self.profile, request_id, prompt_sha256.to_owned())
    }

    fn auth_headers(&self) -> Result<Option<HeaderMap>, TriageError> {
        let Some(token) = &self.bearer_token else {
            return Ok(None);
        };
        let mut headers = HeaderMap::new();
        let value = HeaderValue::from_str(&format!("Bearer {}", token.as_str())).map_err(|_| {
            TriageError::Validation {
                field: "bearer_token".to_owned(),
                reason: "token contains invalid HTTP header bytes".to_owned(),
            }
        })?;
        headers.insert(AUTHORIZATION, value);
        Ok(Some(headers))
    }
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

    let mut noul_suspicious = None;
    if let Some(Answer::Noul(nr)) = parsed.answers.get(SUSPICIOUS_QUESTION_NAME) {
        validate_unit_prob("noul", nr.noul)?;
        noul_suspicious = Some(nr.noul);
    }

    let primary = parsed
        .answers
        .get(TRIAGE_QUESTION_NAME)
        .or_else(|| parsed.answers.values().next())
        .ok_or_else(|| TriageError::InvalidResponse("missing primary answer".to_owned()))?;

    match primary {
        Answer::Choice(choice_resp) => {
            if choice_resp.probabilities.is_empty() {
                return Err(TriageError::InvalidResponse(
                    "choice answer missing probability map".to_owned(),
                ));
            }
            validate_unit_prob("choice.confidence", choice_resp.confidence)?;
            for (k, &v) in &choice_resp.probabilities {
                validate_unit_prob(k, v)?;
            }
            let calibrated_probs = apply_temperature_scaling(
                &choice_resp.probabilities,
                profile.calibration_temperature,
            );
            let calibrated_conf = calibrated_probs
                .get(&choice_resp.choice)
                .copied()
                .unwrap_or(choice_resp.confidence)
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
            validate_unit_prob("noul", nr.noul)?;
            let label = if nr.noul >= 0.5 {
                "escalate_stage2".to_owned()
            } else {
                "benign".to_owned()
            };
            let conf = if nr.noul >= 0.5 {
                nr.noul
            } else {
                1.0 - nr.noul
            };
            let mut probs = BTreeMap::new();
            probs.insert("true".to_owned(), nr.noul);
            probs.insert("false".to_owned(), 1.0 - nr.noul);
            Ok(System1Evaluation {
                model_id: parsed.model,
                outcome_label: label,
                confidence: conf,
                calibrated_confidence: conf,
                probabilities: probs,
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
            if !sr.score.is_finite() {
                return Err(TriageError::InvalidResponse(
                    "score value is non-finite".to_owned(),
                ));
            }
            validate_unit_prob("score.confidence", sr.confidence)?;
            for (k, &v) in &sr.probabilities {
                validate_unit_prob(k, v)?;
            }
            let label = if sr.score >= 0.5 {
                "escalate_stage2".to_owned()
            } else {
                "benign".to_owned()
            };
            Ok(System1Evaluation {
                model_id: parsed.model,
                outcome_label: label,
                confidence: sr.confidence,
                calibrated_confidence: sr.confidence,
                probabilities: sr.probabilities.clone(),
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
) -> BTreeMap<String, f64> {
    let Some(temp) = temperature.filter(|t| t.is_finite() && *t > 0.0) else {
        return probs.clone();
    };
    let inv_t = 1.0 / temp;
    let mut scaled = BTreeMap::new();
    let mut total = 0.0_f64;
    for (k, &p) in probs {
        let clamped = p.max(1e-12);
        let s = clamped.powf(inv_t);
        total += s;
        scaled.insert(k.clone(), s);
    }
    if total <= 0.0 || !total.is_finite() {
        return probs.clone();
    }
    for v in scaled.values_mut() {
        *v = (*v / total).clamp(0.0, 1.0);
    }
    scaled
}
