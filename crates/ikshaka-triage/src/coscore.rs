use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::Utc;
use ikshaka_core::{
    ChatboardHub, ChatboardPost, EntityKind, EntityRef, PostProvenance, sha256_hex,
};
use ikshaka_policy::{
    HybridEgressGate, PseudonymKind, SecretScrubber, SessionPseudonymizer,
    frame_untrusted_telemetry, verify_no_residual_leaks,
};
use ikshaka_storage::SqliteStore;
use serde::{Deserialize, Serialize};
use systemone_core::{EntryType, Questions, SystemOneRequest, choice};
use uuid::Uuid;

use crate::client::System1Client;
use crate::condenser::estimate_tokens;
use crate::error::TriageError;
use crate::profile::System1Primitive;

/// Hard upper bound on candidate items per `score_with_stage1` batch (`ST2-T1`).
pub const MAX_COSCORE_BATCH_SIZE: usize = 16;

/// Single candidate hypothesis or entity context submitted by Stage 2 for Stage 1 co-scoring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoScoreItem {
    pub item_id: String,
    pub summary: String,
    #[serde(default)]
    pub entities: Vec<EntityRef>,
    pub question: String,
}

/// Bounded Stage 2 -> Stage 1 `score_with_stage1` batch co-scoring request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoScoreBatchRequest {
    pub session_id: String,
    pub max_items: usize,
    pub items: Vec<CoScoreItem>,
}

/// Calibrated Stage 1 probability card produced for a single [`CoScoreItem`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CoScoreCard {
    pub item_id: String,
    pub outcome_label: String,
    pub calibrated_confidence: f64,
    pub probabilities: BTreeMap<String, f64>,
    pub chatboard_post_id: Option<Uuid>,
    pub prompt_sha256: String,
}

/// Aggregated response from Stage 1 batch co-scoring.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CoScoreBatchResponse {
    pub batch_id: Uuid,
    pub model_id: String,
    pub cards: Vec<CoScoreCard>,
    pub degraded: bool,
}

/// Executes bounded Stage 2 `score_with_stage1` batch evaluations over [`System1Client`]
/// and optionally records calibrated `PostProvenance::Stage1` cards on Chatboard / SQLite.
pub struct CoScorer {
    client: Arc<System1Client>,
}

impl CoScorer {
    /// Creates a `CoScorer` backed by `client`.
    pub fn new(client: Arc<System1Client>) -> Self {
        Self { client }
    }

    /// Validates batch caps, frames & optionally PII-scrubs items, evaluates via `/v1/systemone`,
    /// and appends `PostProvenance::Stage1` cards to `chatboard` / `sqlite` if provided.
    pub async fn score_batch(
        &self,
        request: &CoScoreBatchRequest,
        chatboard: Option<&dyn ChatboardHub>,
        sqlite: Option<&SqliteStore>,
        hybrid_gate: Option<&HybridEgressGate>,
        mut pseudonymizer: Option<&mut SessionPseudonymizer>,
    ) -> Result<CoScoreBatchResponse, TriageError> {
        if request.session_id.trim().is_empty() {
            return Err(TriageError::Validation {
                field: "session_id".to_owned(),
                reason: "must not be empty".to_owned(),
            });
        }
        if request.items.is_empty() {
            return Err(TriageError::Validation {
                field: "items".to_owned(),
                reason: "co-score batch must contain at least one item".to_owned(),
            });
        }
        if request.max_items == 0 || request.max_items > MAX_COSCORE_BATCH_SIZE {
            return Err(TriageError::Validation {
                field: "max_items".to_owned(),
                reason: format!("must be within 1..={MAX_COSCORE_BATCH_SIZE}"),
            });
        }
        if request.items.len() > request.max_items {
            return Err(TriageError::Validation {
                field: "items".to_owned(),
                reason: format!(
                    "item count {} exceeds request max_items {}",
                    request.items.len(),
                    request.max_items
                ),
            });
        }

        let requires_scrub = self.client.profile().must_scrub_pii();
        if requires_scrub && (hybrid_gate.is_none() || pseudonymizer.is_none()) {
            return Err(TriageError::PolicyViolation {
                rule: "triage.coscore_hybrid_redaction_required".to_owned(),
                reason:
                    "HybridEgressGate and SessionPseudonymizer required for remote/cloud co-scoring"
                        .to_owned(),
            });
        }

        let mut cards = Vec::with_capacity(request.items.len());
        let model_id = self.client.profile().model_id.clone();

        for item in &request.items {
            if item.item_id.trim().is_empty() || item.question.trim().is_empty() {
                return Err(TriageError::Validation {
                    field: "item".to_owned(),
                    reason: "item_id and question must not be empty".to_owned(),
                });
            }

            let mut summary = item.summary.clone();
            let mut question = item.question.clone();
            let mut iocs: Vec<String> = item.entities.iter().map(|e| e.id.clone()).collect();

            if requires_scrub && let Some(pseudo) = pseudonymizer.as_deref_mut() {
                let mut scrubber = SecretScrubber::default();
                for ent in &item.entities {
                    match ent.kind {
                        EntityKind::Host => scrubber.add_internal_host(&ent.id),
                        EntityKind::User => scrubber.add_user(&ent.id),
                        _ => {}
                    }
                }
                let (clean_sum, _) = scrubber.scrub_with_pseudonymizer(&summary, pseudo);
                let (clean_q, _) = scrubber.scrub_with_pseudonymizer(&question, pseudo);
                verify_no_residual_leaks(&clean_sum)?;
                verify_no_residual_leaks(&clean_q)?;
                summary = clean_sum;
                question = clean_q;
                iocs = item
                    .entities
                    .iter()
                    .map(|ent| match ent.kind {
                        EntityKind::Host => pseudo.pseudonymize(PseudonymKind::Host, &ent.id),
                        EntityKind::User => pseudo.pseudonymize(PseudonymKind::User, &ent.id),
                        _ => scrubber.scrub_with_pseudonymizer(&ent.id, pseudo).0,
                    })
                    .collect();
            }

            let framed = frame_untrusted_telemetry("stage2-coscore", &item.item_id, &summary);
            let est_tokens = estimate_tokens(&framed) + estimate_tokens(&question);
            self.client.profile().validate_request_capabilities(
                System1Primitive::Choice,
                4,
                est_tokens,
            )?;

            let mut questions = Questions::new();
            questions.insert(
                "triage_verdict".to_owned(),
                choice(
                    EntryType::from(question.clone()),
                    [
                        ("benign", None),
                        ("immediate_containment", None),
                        ("escalate_stage2", None),
                        ("insufficient", None),
                    ],
                ),
            );
            let sys_req = SystemOneRequest {
                state: EntryType::from(framed.clone()),
                questions,
                model: Some(model_id.clone()),
            };
            let prompt_sha256 = sha256_hex(framed.as_bytes());
            let eval = self
                .client
                .evaluate_raw_request(&sys_req, est_tokens, &prompt_sha256)
                .await?;

            let mut post_id = None;
            if chatboard.is_some() || sqlite.is_some() {
                let post = ChatboardPost {
                    post_id: Uuid::now_v7(),
                    created_at: Utc::now(),
                    provenance: PostProvenance::Stage1,
                    source_label: format!("stage1:{}", eval.model_id),
                    title: format!("Stage 1 co-score: {}", item.item_id),
                    body: format!(
                        "outcome={} calibrated_confidence={:.3} prompt_sha256={}",
                        eval.outcome_label, eval.calibrated_confidence, eval.prompt_sha256
                    ),
                    iocs,
                    referenced_events: Vec::new(),
                };
                if let Some(hub) = chatboard {
                    post_id = Some(hub.post(post.clone()).await?);
                }
                if let Some(store) = sqlite {
                    let stored_id = store.append_chatboard_post(&post)?;
                    if post_id.is_none() {
                        post_id = Some(stored_id);
                    }
                }
            }

            cards.push(CoScoreCard {
                item_id: item.item_id.clone(),
                outcome_label: eval.outcome_label,
                calibrated_confidence: eval.calibrated_confidence,
                probabilities: eval.probabilities,
                chatboard_post_id: post_id,
                prompt_sha256: eval.prompt_sha256,
            });
        }

        Ok(CoScoreBatchResponse {
            batch_id: Uuid::now_v7(),
            model_id,
            cards,
            degraded: false,
        })
    }
}
