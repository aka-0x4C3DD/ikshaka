use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use ikshaka_core::{
    ChatboardHub, ChatboardPost, CoreError, EntityKind, EntityRef, PostProvenance, sha256_hex,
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

/// Rolling window rate-limit configuration protecting `/v1/systemone` from Stage 2 floods (`ST2-T1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoScoreRateLimit {
    pub window_secs: u64,
    pub max_calls_per_window: usize,
}

impl Default for CoScoreRateLimit {
    fn default() -> Self {
        Self {
            window_secs: 60,
            max_calls_per_window: 32,
        }
    }
}

impl CoScoreRateLimit {
    /// Validates that both rolling window duration and per-window call cap are positive.
    pub fn validate(&self) -> Result<(), TriageError> {
        if self.window_secs == 0 {
            return Err(TriageError::Validation {
                field: "window_secs".to_owned(),
                reason: "CoScoreRateLimit window_secs must be greater than zero".to_owned(),
            });
        }
        if self.max_calls_per_window == 0 {
            return Err(TriageError::Validation {
                field: "max_calls_per_window".to_owned(),
                reason: "CoScoreRateLimit max_calls_per_window must be greater than zero"
                    .to_owned(),
            });
        }
        Ok(())
    }
}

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

struct PreparedCoScoreItem {
    item_id: String,
    request: SystemOneRequest,
    estimated_tokens: usize,
    prompt_sha256: String,
    iocs: Vec<String>,
}

/// Executes bounded, rate-limited Stage 2 `score_with_stage1` batch evaluations over
/// [`System1Client`] and optionally records calibrated `PostProvenance::Stage1` cards on
/// Chatboard / SQLite (with zero ability to suppress or whitelist alerts).
pub struct CoScorer {
    client: Arc<System1Client>,
    rate_limit: CoScoreRateLimit,
    call_timestamps: Mutex<VecDeque<Instant>>,
}

impl CoScorer {
    /// Creates a `CoScorer` backed by `client` with default [`CoScoreRateLimit`].
    pub fn new(client: Arc<System1Client>) -> Self {
        Self {
            client,
            rate_limit: CoScoreRateLimit::default(),
            call_timestamps: Mutex::new(VecDeque::new()),
        }
    }

    /// Configures a bounded rolling rate limit (`window_secs`, `max_calls_per_window`).
    pub fn with_rate_limit(mut self, rate_limit: CoScoreRateLimit) -> Result<Self, TriageError> {
        rate_limit.validate()?;
        self.rate_limit = rate_limit;
        Ok(self)
    }

    /// Returns the configured rolling rate limit.
    pub fn rate_limit(&self) -> &CoScoreRateLimit {
        &self.rate_limit
    }

    /// Returns the remaining `/v1/systemone` co-score call budget in the current rolling window.
    pub fn remaining_window_budget(&self) -> usize {
        self.remaining_window_budget_at(Instant::now())
    }

    /// Alias for [`Self::score_batch`] matching the `ikshaka-mcp` `score_with_stage1` contract.
    pub async fn score_with_stage1(
        &self,
        request: &CoScoreBatchRequest,
        chatboard: Option<&dyn ChatboardHub>,
        sqlite: Option<&SqliteStore>,
        hybrid_gate: Option<&HybridEgressGate>,
        pseudonymizer: Option<&mut SessionPseudonymizer>,
    ) -> Result<CoScoreBatchResponse, TriageError> {
        self.score_batch(request, chatboard, sqlite, hybrid_gate, pseudonymizer)
            .await
    }

    /// Validates batch caps & rolling rate limits, frames & optionally PII-scrubs items,
    /// evaluates via `/v1/systemone`, and appends `PostProvenance::Stage1` cards to `chatboard` / `sqlite`.
    pub async fn score_batch(
        &self,
        request: &CoScoreBatchRequest,
        chatboard: Option<&dyn ChatboardHub>,
        sqlite: Option<&SqliteStore>,
        hybrid_gate: Option<&HybridEgressGate>,
        mut pseudonymizer: Option<&mut SessionPseudonymizer>,
    ) -> Result<CoScoreBatchResponse, TriageError> {
        validate_batch_request(request)?;

        let requires_scrub = self.client.profile().must_scrub_pii();
        if requires_scrub && (hybrid_gate.is_none() || pseudonymizer.is_none()) {
            return Err(TriageError::PolicyViolation {
                rule: "triage.coscore_hybrid_redaction_required".to_owned(),
                reason:
                    "HybridEgressGate and SessionPseudonymizer required for remote/cloud co-scoring"
                        .to_owned(),
            });
        }

        let model_id = self.client.profile().model_id.clone();
        let mut prepared_items = Vec::with_capacity(request.items.len());
        for item in &request.items {
            prepared_items.push(self.prepare_item(
                item,
                &model_id,
                requires_scrub,
                pseudonymizer.as_deref_mut(),
            )?);
        }

        // Enforce rolling rate limit atomically before dispatching ANY `/v1/systemone` call.
        self.reserve_rate_limit_at(prepared_items.len(), Instant::now())?;

        let calibrated = self.client.profile().calibrated;
        let mut cards = Vec::with_capacity(prepared_items.len());
        for prepared in prepared_items {
            let eval = self
                .client
                .evaluate_raw_request(
                    &prepared.request,
                    prepared.estimated_tokens,
                    &prepared.prompt_sha256,
                )
                .await?;

            let post_id = persist_stage1_card(
                chatboard,
                sqlite,
                &prepared.item_id,
                &eval,
                calibrated,
                prepared.iocs,
            )
            .await?;

            cards.push(CoScoreCard {
                item_id: prepared.item_id,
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

    fn prepare_item(
        &self,
        item: &CoScoreItem,
        model_id: &str,
        requires_scrub: bool,
        pseudonymizer: Option<&mut SessionPseudonymizer>,
    ) -> Result<PreparedCoScoreItem, TriageError> {
        if item.item_id.trim().is_empty() || item.question.trim().is_empty() {
            return Err(TriageError::Validation {
                field: "item".to_owned(),
                reason: "item_id and question must not be empty".to_owned(),
            });
        }

        let mut summary = item.summary.clone();
        let mut question = item.question.clone();
        let mut wire_item_id = item.item_id.clone();
        let mut iocs: Vec<String> = item.entities.iter().map(|e| e.id.clone()).collect();

        if requires_scrub && let Some(pseudo) = pseudonymizer {
            let mut scrubber = SecretScrubber::default();
            for ent in &item.entities {
                match ent.kind {
                    EntityKind::Host => scrubber.add_internal_host(&ent.id),
                    EntityKind::User => scrubber.add_user(&ent.id),
                    _ => {}
                }
            }
            let (clean_id, _) = scrubber.scrub_with_pseudonymizer(&wire_item_id, pseudo);
            let (clean_sum, _) = scrubber.scrub_with_pseudonymizer(&summary, pseudo);
            let (clean_q, _) = scrubber.scrub_with_pseudonymizer(&question, pseudo);
            verify_no_residual_leaks(&clean_id)?;
            verify_no_residual_leaks(&clean_sum)?;
            verify_no_residual_leaks(&clean_q)?;
            wire_item_id = clean_id;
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

        let framed = frame_untrusted_telemetry("stage2-coscore", &wire_item_id, &summary);
        if requires_scrub {
            verify_no_residual_leaks(&framed)?;
        }
        let est_tokens = estimate_tokens(&framed) + estimate_tokens(&question);
        self.client
            .profile()
            .validate_request_capabilities_with_danger_zone(
                System1Primitive::Choice,
                4,
                est_tokens,
                self.client.danger_zone(),
            )?;

        let mut questions = Questions::new();
        questions.insert(
            "triage_verdict".to_owned(),
            choice(
                EntryType::from(question),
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
            model: Some(model_id.to_owned()),
        };
        let prompt_sha256 = sha256_hex(framed.as_bytes());
        Ok(PreparedCoScoreItem {
            item_id: item.item_id.clone(),
            request: sys_req,
            estimated_tokens: est_tokens,
            prompt_sha256,
            iocs,
        })
    }

    fn prune_expired_locked(&self, guard: &mut VecDeque<Instant>, now: Instant) {
        let window = Duration::from_secs(self.rate_limit.window_secs);
        while let Some(&front) = guard.front() {
            if now.saturating_duration_since(front) >= window {
                guard.pop_front();
            } else {
                break;
            }
        }
    }

    fn remaining_window_budget_at(&self, now: Instant) -> usize {
        let mut guard = match self.call_timestamps.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        self.prune_expired_locked(&mut guard, now);
        self.rate_limit
            .max_calls_per_window
            .saturating_sub(guard.len())
    }

    fn reserve_rate_limit_at(&self, count: usize, now: Instant) -> Result<(), TriageError> {
        let mut guard = match self.call_timestamps.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        self.prune_expired_locked(&mut guard, now);
        let active = guard.len();
        if active.saturating_add(count) > self.rate_limit.max_calls_per_window {
            return Err(TriageError::PolicyViolation {
                rule: "triage.coscore_rate_limit".to_owned(),
                reason: format!(
                    "score_with_stage1 rate limit exceeded: requested {count} calls with {active}/{} used in {}s window",
                    self.rate_limit.max_calls_per_window, self.rate_limit.window_secs
                ),
            });
        }
        for _ in 0..count {
            guard.push_back(now);
        }
        Ok(())
    }
}

fn validate_batch_request(request: &CoScoreBatchRequest) -> Result<(), TriageError> {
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
    Ok(())
}

async fn persist_stage1_card(
    chatboard: Option<&dyn ChatboardHub>,
    sqlite: Option<&SqliteStore>,
    item_id: &str,
    eval: &crate::client::System1Evaluation,
    calibrated: bool,
    iocs: Vec<String>,
) -> Result<Option<Uuid>, TriageError> {
    if chatboard.is_none() && sqlite.is_none() {
        return Ok(None);
    }

    let post = ChatboardPost {
        post_id: Uuid::now_v7(),
        created_at: Utc::now(),
        provenance: PostProvenance::Stage1,
        source_label: format!("stage1:{}", eval.model_id),
        title: format!("Stage 1 co-score: {item_id}"),
        body: format!(
            "outcome={} calibrated={} calibrated_confidence={:.3} prompt_sha256={}",
            eval.outcome_label, calibrated, eval.calibrated_confidence, eval.prompt_sha256
        ),
        iocs,
        referenced_events: Vec::new(),
    };

    let mut post_id = None;
    if let Some(hub) = chatboard {
        post_id = Some(hub.post(post.clone()).await?);
    }
    if let Some(store) = sqlite {
        match store.append_chatboard_post(&post) {
            Ok(stored_id) => {
                if post_id.is_none() {
                    post_id = Some(stored_id);
                }
            }
            // If `chatboard` is backed by the same `SqliteStore`, ignore duplicate `post_id`.
            Err(CoreError::Conflict { .. }) if post_id == Some(post.post_id) => {}
            Err(err) => return Err(err.into()),
        }
    }

    Ok(post_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{System1EndpointProfile, System1TransportConfig};

    #[test]
    fn coscore_rolling_rate_limit_recovers_after_window_expires() {
        let profile = System1EndpointProfile::kev_small(
            "unit-kev",
            System1TransportConfig::HttpUrl("http://127.0.0.1:8009".to_owned()),
            "kev-4b",
        );
        let client = Arc::new(System1Client::new(profile, None).unwrap());
        let scorer = CoScorer::new(client)
            .with_rate_limit(CoScoreRateLimit {
                window_secs: 10,
                max_calls_per_window: 3,
            })
            .unwrap();

        let t0 = Instant::now();
        assert_eq!(scorer.remaining_window_budget_at(t0), 3);
        scorer.reserve_rate_limit_at(2, t0).unwrap();
        assert_eq!(scorer.remaining_window_budget_at(t0), 1);

        // Requesting 2 when only 1 slot remains fails atomically without consuming slot #3
        assert!(matches!(
            scorer.reserve_rate_limit_at(2, t0 + Duration::from_secs(5)),
            Err(TriageError::PolicyViolation { .. })
        ));
        assert_eq!(
            scorer.remaining_window_budget_at(t0 + Duration::from_secs(5)),
            1
        );

        // Once 10s window expires, full budget of 3 is restored
        assert_eq!(
            scorer.remaining_window_budget_at(t0 + Duration::from_secs(10)),
            3
        );
        scorer
            .reserve_rate_limit_at(3, t0 + Duration::from_secs(10))
            .unwrap();
        assert_eq!(
            scorer.remaining_window_budget_at(t0 + Duration::from_secs(10)),
            0
        );
    }
}
