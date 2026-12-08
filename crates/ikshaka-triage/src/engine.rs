use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use chrono::Utc;
use ikshaka_bus::DurableOutbox;
use ikshaka_core::{
    BoxFuture, CoreError, EntityGraphSnapshot, EventEnvelope, Severity, System1Classifier,
    TriageOutcome, TriageVerdict, sha256_hex,
};
use ikshaka_graph::SlidingEntityGraph;
use ikshaka_policy::{BALANCED_CONFIDENCE_FLOOR, HybridEgressGate, SessionPseudonymizer};
use ikshaka_storage::SqliteStore;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::client::System1Client;
use crate::condenser::WindowCondenser;
use crate::error::TriageError;
use crate::prefilter::{PreFilter, PreFilterConfig};

/// Circuit-breaker configuration protecting Stage 1 against prolonged BYO `/v1/systemone` outages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CircuitBreakerConfig {
    pub failure_threshold: usize,
    pub recovery_cooldown_secs: u64,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 3,
            recovery_cooldown_secs: 30,
        }
    }
}

#[derive(Debug)]
struct CircuitBreaker {
    config: CircuitBreakerConfig,
    consecutive_failures: AtomicUsize,
    degraded: AtomicBool,
    opened_at: Mutex<Option<Instant>>,
}

impl CircuitBreaker {
    fn new(config: CircuitBreakerConfig) -> Self {
        Self {
            config,
            consecutive_failures: AtomicUsize::new(0),
            degraded: AtomicBool::new(false),
            opened_at: Mutex::new(None),
        }
    }

    fn is_degraded(&self) -> bool {
        self.degraded.load(Ordering::SeqCst)
    }

    async fn should_allow_probe(&self) -> bool {
        if !self.is_degraded() {
            return true;
        }
        let guard = self.opened_at.lock().await;
        match *guard {
            Some(ts) => ts.elapsed() >= Duration::from_secs(self.config.recovery_cooldown_secs),
            None => true,
        }
    }

    async fn record_success(&self) {
        self.consecutive_failures.store(0, Ordering::SeqCst);
        self.degraded.store(false, Ordering::SeqCst);
        let mut guard = self.opened_at.lock().await;
        *guard = None;
    }

    async fn record_failure(&self) {
        let count = self.consecutive_failures.fetch_add(1, Ordering::SeqCst) + 1;
        if count >= self.config.failure_threshold.max(1) {
            self.degraded.store(true, Ordering::SeqCst);
            let mut guard = self.opened_at.lock().await;
            *guard = Some(Instant::now());
        }
    }
}

/// Stage 1 fast triage orchestrator connecting `PreFilter`, `SlidingEntityGraph`,
/// `WindowCondenser`, pure-Rust `System1Client`, `DurableOutbox`, and fail-closed circuit breaking.
pub struct Stage1TriageEngine {
    client: Arc<System1Client>,
    graph: Arc<SlidingEntityGraph>,
    prefilter: Mutex<PreFilter>,
    condenser: WindowCondenser,
    outbox: Option<Arc<DurableOutbox>>,
    sqlite: Option<Arc<SqliteStore>>,
    hybrid_gate: Option<Arc<HybridEgressGate>>,
    breaker: CircuitBreaker,
    autonomous_containment_floor: f64,
}

impl Stage1TriageEngine {
    /// Creates a Stage 1 triage engine backed by `client` and `graph`.
    pub fn new(client: Arc<System1Client>, graph: Arc<SlidingEntityGraph>) -> Self {
        Self {
            client,
            graph,
            prefilter: Mutex::new(PreFilter::new(PreFilterConfig::default())),
            condenser: WindowCondenser::new(64),
            outbox: None,
            sqlite: None,
            hybrid_gate: None,
            breaker: CircuitBreaker::new(CircuitBreakerConfig::default()),
            autonomous_containment_floor: BALANCED_CONFIDENCE_FLOOR,
        }
    }

    /// Attaches a `redb` `DurableOutbox` for atomic `EscalateStage2` persistence.
    pub fn with_outbox(mut self, outbox: Arc<DurableOutbox>) -> Self {
        self.outbox = Some(outbox);
        self
    }

    /// Attaches `SqliteStore` for live active IoC watchlist evaluation.
    pub fn with_sqlite(mut self, sqlite: Arc<SqliteStore>) -> Self {
        self.sqlite = Some(sqlite);
        self
    }

    /// Attaches `HybridEgressGate` for PII scrubbing when dispatching to remote/cloud System-1.
    pub fn with_hybrid_gate(mut self, gate: Arc<HybridEgressGate>) -> Self {
        self.hybrid_gate = Some(gate);
        self
    }

    /// Configures circuit-breaker thresholds for `System1Degraded` failover.
    pub fn with_circuit_breaker(mut self, config: CircuitBreakerConfig) -> Self {
        self.breaker = CircuitBreaker::new(config);
        self
    }

    /// Runs full Stage 1 triage over `snapshot` and `events`, enforcing `non_benign_floor`,
    /// uncalibrated containment lock, durable `redb` escalation, and `HumanReviewBacklog` degradation.
    pub async fn triage_batch(
        &self,
        snapshot: &EntityGraphSnapshot,
        events: &[EventEnvelope],
    ) -> Result<TriageVerdict, TriageError> {
        let now = Utc::now();
        let watchlist = if let Some(store) = &self.sqlite {
            store.active_watchlist(now)?
        } else {
            Vec::new()
        };

        let forwarded = {
            let mut pf = self.prefilter.lock().await;
            let (fwd, _) = pf.filter_batch(events, &watchlist, now);
            fwd
        };

        for ev in events {
            self.graph.ingest_event_sync(ev)?;
        }

        let max_nodes = snapshot.nodes.len().max(32);
        let report = self
            .graph
            .analyze_neighborhood(snapshot.root_entity.as_ref(), max_nodes)?;
        let has_high_or_crit_event = events.iter().any(|e| e.severity >= Severity::High);
        let effective_floor = report.non_benign_floor || has_high_or_crit_event;

        // Fast benign short-circuit only when prefilter filtered everything out AND graph floor is clean.
        if !events.is_empty() && forwarded.is_empty() && !effective_floor {
            return Ok(TriageVerdict {
                verdict_id: Uuid::now_v7(),
                event_ids: events.iter().map(|e| e.event_id).collect(),
                snapshot_id: Some(report.snapshot.snapshot_id),
                outcome: TriageOutcome::Benign,
                confidence: 1.0,
                model_id: self.client.profile().model_id.clone(),
                calibrated: self.client.profile().calibrated,
                prompt_sha256: sha256_hex(b"prefilter:benign"),
                rule_ids: Vec::new(),
                rationale: "filtered as benign noise with clean graph anomaly floor".to_owned(),
                created_at: now,
            });
        }

        let candidate_events = if forwarded.is_empty() {
            events
        } else {
            &forwarded
        };
        let mut pseudo = if self.client.profile().must_scrub_pii() {
            Some(SessionPseudonymizer::new()?)
        } else {
            None
        };
        let window = self.condenser.condense(
            &report,
            candidate_events,
            self.client.profile(),
            self.hybrid_gate.as_deref(),
            pseudo.as_mut(),
        )?;

        if !self.breaker.should_allow_probe().await {
            return Ok(self.degraded_verdict(&window, effective_floor, "circuit breaker open"));
        }

        match self.client.evaluate_window(&window).await {
            Ok(eval) => {
                self.breaker.record_success().await;
                let outcome = resolve_verdict_outcome(
                    &eval.outcome_label,
                    eval.calibrated_confidence,
                    self.client.profile().calibrated,
                    effective_floor,
                    self.autonomous_containment_floor,
                );
                let verdict = TriageVerdict {
                    verdict_id: Uuid::now_v7(),
                    event_ids: window.event_ids.clone(),
                    snapshot_id: Some(window.snapshot_id),
                    outcome,
                    confidence: eval.calibrated_confidence,
                    model_id: eval.model_id,
                    calibrated: self.client.profile().calibrated,
                    prompt_sha256: eval.prompt_sha256,
                    rule_ids: report.floor_reasons.clone(),
                    rationale: format!(
                        "system1={} conf={:.3} floor={} reasons={:?}",
                        eval.outcome_label,
                        eval.calibrated_confidence,
                        effective_floor,
                        report.floor_reasons
                    ),
                    created_at: Utc::now(),
                };
                if verdict.outcome == TriageOutcome::EscalateStage2
                    && let Some(outbox) = &self.outbox
                {
                    outbox.enqueue_escalation(verdict.clone())?;
                }
                Ok(verdict)
            }
            Err(
                err @ (TriageError::Transport(_)
                | TriageError::RemoteStatus {
                    status: 429 | 500..=599,
                    ..
                }),
            ) => {
                self.breaker.record_failure().await;
                let verdict = self.degraded_verdict(&window, effective_floor, &err.to_string());
                if verdict.outcome == TriageOutcome::EscalateStage2
                    && let Some(outbox) = &self.outbox
                {
                    outbox.enqueue_escalation(verdict.clone())?;
                }
                Ok(verdict)
            }
            Err(err) => Err(err),
        }
    }

    fn degraded_verdict(
        &self,
        window: &crate::condenser::CondensedWindow,
        effective_floor: bool,
        reason: &str,
    ) -> TriageVerdict {
        TriageVerdict {
            verdict_id: Uuid::now_v7(),
            event_ids: window.event_ids.clone(),
            snapshot_id: Some(window.snapshot_id),
            outcome: TriageOutcome::HumanReviewBacklog,
            confidence: window.anomaly_report.composite_score,
            model_id: self.client.profile().model_id.clone(),
            calibrated: false,
            prompt_sha256: window.prompt_sha256.clone(),
            rule_ids: window.anomaly_report.floor_reasons.clone(),
            rationale: format!(
                "System1Degraded (non_benign_floor={effective_floor}); queued for HumanReviewBacklog: {reason}"
            ),
            created_at: Utc::now(),
        }
    }
}

impl System1Classifier for Stage1TriageEngine {
    fn classify<'a>(
        &'a self,
        snapshot: &'a EntityGraphSnapshot,
        events: &'a [EventEnvelope],
    ) -> BoxFuture<'a, Result<TriageVerdict, CoreError>> {
        Box::pin(async move {
            self.triage_batch(snapshot, events)
                .await
                .map_err(CoreError::from)
        })
    }

    fn is_degraded(&self) -> bool {
        self.breaker.is_degraded()
    }
}

fn resolve_verdict_outcome(
    label: &str,
    calibrated_confidence: f64,
    profile_calibrated: bool,
    non_benign_floor: bool,
    containment_floor: f64,
) -> TriageOutcome {
    match label {
        "benign" => {
            if non_benign_floor {
                TriageOutcome::EscalateStage2
            } else {
                TriageOutcome::Benign
            }
        }
        "immediate_containment" => {
            if profile_calibrated && calibrated_confidence >= containment_floor {
                TriageOutcome::ImmediateContainment
            } else {
                TriageOutcome::EscalateStage2
            }
        }
        "escalate_stage2" => TriageOutcome::EscalateStage2,
        _ => {
            if non_benign_floor {
                TriageOutcome::EscalateStage2
            } else {
                TriageOutcome::HumanReviewBacklog
            }
        }
    }
}
