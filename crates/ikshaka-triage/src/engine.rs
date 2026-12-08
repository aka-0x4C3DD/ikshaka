use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use chrono::{TimeDelta, Utc};
use ikshaka_bus::{DurableOutbox, OutboxKind, OutboxPayload, OutboxStatus, PriorityEventBus};
use ikshaka_core::{
    ApprovalGate, ApprovalRequest, BlastRadiusTier, BoxFuture, BusMessage, BusPayload, BusPriority,
    CoreError, EntityGraphSnapshot, EntityKind, EntityRef, EventBus, EventEnvelope, KillSwitch,
    SecurityProfile, Severity, System1Classifier, TriageOutcome, TriageVerdict, sha256_hex,
};
use ikshaka_graph::{GraphAnomalyReport, SlidingEntityGraph};
use ikshaka_policy::{
    ActionPolicyContext, AtomicKillSwitch, BALANCED_MAX_TTL_SECS, HybridEgressGate,
    PolicyApprovalGate, PolicyDecision, ProtectedAssets, SecurityProfileEngine,
    SessionPseudonymizer,
};
use ikshaka_storage::{IncidentRecord, IncidentStatus, SqliteStore};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::client::{System1Client, System1Evaluation};
use crate::condenser::{CondensedWindow, WindowCondenser};
use crate::error::TriageError;
use crate::prefilter::{PreFilter, PreFilterConfig};

const MAX_BATCH_ROOTS: usize = 64;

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

/// Summary returned by [`Stage1TriageEngine::drain_backlog_on_recovery`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BacklogDrainReport {
    pub drained_count: usize,
    pub escalated_count: usize,
    pub human_review_count: usize,
    pub benign_count: usize,
    pub requeued_count: usize,
    pub still_degraded: bool,
    pub verdict_ids: Vec<Uuid>,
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

    async fn trip_degraded_immediately(&self) {
        let threshold = self.config.failure_threshold.max(1);
        let _ = self
            .consecutive_failures
            .fetch_max(threshold, Ordering::SeqCst);
        self.degraded.store(true, Ordering::SeqCst);
        let mut guard = self.opened_at.lock().await;
        *guard = Some(Instant::now());
    }
}

/// Stage 1 fast triage orchestrator connecting `PreFilter`, `SlidingEntityGraph`,
/// `WindowCondenser`, pure-Rust `System1Client`, `SecurityProfileEngine`, `ProtectedAssets`,
/// `AtomicKillSwitch`, `DurableOutbox`, `SqliteStore`, and fail-closed circuit breaking.
pub struct Stage1TriageEngine {
    client: Arc<System1Client>,
    graph: Arc<SlidingEntityGraph>,
    prefilter: Mutex<PreFilter>,
    condenser: WindowCondenser,
    outbox: Option<Arc<DurableOutbox>>,
    sqlite: Option<Arc<SqliteStore>>,
    bus: Option<Arc<PriorityEventBus>>,
    hybrid_gate: Option<Arc<HybridEgressGate>>,
    security_profile: Option<SecurityProfile>,
    protected_assets: ProtectedAssets,
    kill_switch: Option<Arc<AtomicKillSwitch>>,
    approval_gate: Option<Arc<PolicyApprovalGate>>,
    breaker: CircuitBreaker,
    drain_lock: Mutex<()>,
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
            bus: None,
            hybrid_gate: None,
            security_profile: None,
            protected_assets: ProtectedAssets::default(),
            kill_switch: None,
            approval_gate: None,
            breaker: CircuitBreaker::new(CircuitBreakerConfig::default()),
            drain_lock: Mutex::new(()),
        }
    }

    /// Attaches a `redb` `DurableOutbox` for atomic escalation, containment, and `Medium` spill persistence.
    pub fn with_outbox(mut self, outbox: Arc<DurableOutbox>) -> Self {
        self.outbox = Some(outbox);
        self
    }

    /// Attaches `SqliteStore` for live watchlist evaluation, incident persistence, and `HumanReviewBacklog` pinning.
    pub fn with_sqlite(mut self, sqlite: Arc<SqliteStore>) -> Self {
        self.sqlite = Some(sqlite);
        self
    }

    /// Attaches `PriorityEventBus` for un-sheddable `P0` escalation and `HumanReviewBacklog` notifications.
    pub fn with_bus(mut self, bus: Arc<PriorityEventBus>) -> Self {
        self.bus = Some(bus);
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

    /// Sets the active `SecurityProfile` governing autonomous Stage 1 `ImmediateContainment`.
    pub fn with_security_profile(mut self, profile: SecurityProfile) -> Self {
        self.security_profile = Some(profile);
        self
    }

    /// Sets the `ProtectedAssets` blocklist checked across all involved targets/hosts/IPs.
    pub fn with_protected_assets(mut self, protected_assets: ProtectedAssets) -> Self {
        self.protected_assets = protected_assets;
        self
    }

    /// Attaches a lock-free `AtomicKillSwitch` blocking autonomous containment immediately on trip.
    pub fn with_kill_switch(mut self, kill_switch: Arc<AtomicKillSwitch>) -> Self {
        self.kill_switch = Some(kill_switch);
        self
    }

    /// Attaches `PolicyApprovalGate` for live `SecurityProfile`, `ProtectedAssets`, and `KillSwitch` sync.
    pub fn with_approval_gate(mut self, gate: Arc<PolicyApprovalGate>) -> Self {
        self.approval_gate = Some(gate);
        self
    }

    /// Customizes the [`WindowCondenser`] batch ceiling.
    pub fn with_condenser(mut self, condenser: WindowCondenser) -> Self {
        self.condenser = condenser;
        self
    }

    /// Customizes the deterministic [`PreFilterConfig`].
    pub fn with_prefilter(mut self, config: PreFilterConfig) -> Self {
        self.prefilter = Mutex::new(PreFilter::new(config));
        self
    }

    /// Returns a handle to the underlying [`System1Client`].
    pub fn client(&self) -> &Arc<System1Client> {
        &self.client
    }

    /// Returns a handle to the underlying [`SlidingEntityGraph`].
    pub fn graph(&self) -> &Arc<SlidingEntityGraph> {
        &self.graph
    }

    /// Runs full Stage 1 triage over `snapshot` and `events`, enforcing `non_benign_floor`,
    /// full `ST1-E1`/`ST1-R1` governance (`calibrated`, `SecurityProfileEngine`, `ProtectedAssets`,
    /// `KillSwitch`), durable `SqliteStore`/`redb` persistence, `HumanReviewBacklog` pinning,
    /// and `Medium` outbox spilling under `System1Degraded`.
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
        let report = self.analyze_batch_neighborhood(snapshot, &forwarded, events, max_nodes)?;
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
        let window = self.condense_for_endpoint(&report, candidate_events)?;

        if !self.breaker.should_allow_probe().await {
            return self
                .handle_outage_window(
                    &window,
                    candidate_events,
                    effective_floor,
                    "circuit breaker open",
                )
                .await;
        }

        match self.client.evaluate_window(&window).await {
            Ok(eval) => {
                self.breaker.record_success().await;
                let verdict = self
                    .build_governed_verdict(
                        &eval,
                        &report,
                        &window,
                        candidate_events,
                        effective_floor,
                    )
                    .await;
                self.persist_verdict(&verdict, &window).await?;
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
                self.handle_outage_window(
                    &window,
                    candidate_events,
                    effective_floor,
                    &err.to_string(),
                )
                .await
            }
            Err(err) => Err(err),
        }
    }

    /// Drains spilled `Medium` backlog items from `redb` `DurableOutbox` idempotently
    /// (`claim` -> evaluate -> `record_success` -> govern/persist -> `ack`) when `/v1/systemone` recovers (`200 OK`),
    /// preserving any already-triaged `Stage2Escalation` / `ContainmentCommand` entries cleanly in `Pending`.
    pub async fn drain_backlog_on_recovery(&self) -> Result<BacklogDrainReport, TriageError> {
        let _guard = self.drain_lock.lock().await;
        let mut report = BacklogDrainReport::default();

        let Some(outbox) = &self.outbox else {
            if self.breaker.is_degraded() {
                self.probe_models_health().await;
            }
            report.still_degraded = self.breaker.is_degraded();
            return Ok(report);
        };

        // Requeue any stale `InFlight` backlog entries from a prior crash before inspecting `Pending`.
        let _ = outbox.requeue_in_flight()?;

        // Snapshot only spilled Medium backlog entries so non-backlog entries (Stage2Escalation,
        // ContainmentCommand) stay `Pending` across HTTP awaits and abort cleanly on KillSwitch.
        let backlog_items: Vec<(Uuid, EventEnvelope)> = outbox
            .all_entries()?
            .into_iter()
            .filter_map(|entry| {
                if entry.status != OutboxStatus::Pending {
                    return None;
                }
                match entry.payload {
                    OutboxPayload::BusMessage(msg) => match msg.payload {
                        BusPayload::Event(ev) if ev.severity == Severity::Medium => {
                            Some((entry.id, *ev))
                        }
                        _ => None,
                    },
                    OutboxPayload::Escalation(_) | OutboxPayload::Containment(_) => None,
                }
            })
            .collect();

        let mut aborted_by_kill_switch = false;
        for (entry_id, ev) in backlog_items {
            match outbox.claim(entry_id) {
                Ok(_) => {}
                Err(CoreError::Conflict { .. }) => continue,
                Err(CoreError::KillSwitchActive) => {
                    aborted_by_kill_switch = true;
                    break;
                }
                Err(err) => {
                    let _ = outbox.requeue_in_flight();
                    return Err(err.into());
                }
            }

            match self.evaluate_recovered_event(&ev).await {
                Ok((eval, graph_report, window, effective_floor)) => {
                    self.breaker.record_success().await;
                    let single = std::slice::from_ref(&ev);
                    let verdict = self
                        .build_governed_verdict(
                            &eval,
                            &graph_report,
                            &window,
                            single,
                            effective_floor,
                        )
                        .await;
                    if let Err(err) = self.persist_verdict(&verdict, &window).await {
                        let _ = outbox.requeue_in_flight();
                        return Err(err);
                    }
                    if let Err(err) = outbox.ack(entry_id) {
                        let _ = outbox.requeue_in_flight();
                        return Err(err.into());
                    }

                    report.drained_count += 1;
                    report.verdict_ids.push(verdict.verdict_id);
                    match verdict.outcome {
                        TriageOutcome::Benign => report.benign_count += 1,
                        TriageOutcome::EscalateStage2 | TriageOutcome::ImmediateContainment => {
                            report.escalated_count += 1;
                        }
                        TriageOutcome::HumanReviewBacklog => report.human_review_count += 1,
                    }
                }
                Err(
                    TriageError::Transport(_)
                    | TriageError::RemoteStatus {
                        status: 429 | 500..=599,
                        ..
                    },
                ) => {
                    self.breaker.trip_degraded_immediately().await;
                    let requeued = outbox.requeue_in_flight()?;
                    report.requeued_count = requeued.len();
                    report.still_degraded = true;
                    return Ok(report);
                }
                Err(err) => {
                    let _ = outbox.requeue_in_flight();
                    return Err(err);
                }
            }
        }

        if !aborted_by_kill_switch && report.drained_count == 0 && self.breaker.is_degraded() {
            self.probe_models_health().await;
        }
        report.still_degraded = self.breaker.is_degraded();
        Ok(report)
    }

    fn analyze_batch_neighborhood(
        &self,
        snapshot: &EntityGraphSnapshot,
        forwarded: &[EventEnvelope],
        events: &[EventEnvelope],
        max_nodes: usize,
    ) -> Result<GraphAnomalyReport, TriageError> {
        if snapshot.root_entity.is_some() || events.is_empty() {
            return Ok(self
                .graph
                .analyze_neighborhood(snapshot.root_entity.as_ref(), max_nodes)?);
        }

        let roots = collect_batch_roots(forwarded, events);
        if roots.is_empty() {
            return Ok(self.graph.analyze_neighborhood(None, max_nodes)?);
        }

        let mut best: Option<GraphAnomalyReport> = None;
        let mut any_floor = false;
        let mut merged_reasons = Vec::new();
        let mut seen_reasons = HashSet::new();

        for root in roots.iter().take(MAX_BATCH_ROOTS) {
            let sub = self.graph.analyze_neighborhood(Some(root), max_nodes)?;
            any_floor |= sub.non_benign_floor;
            for reason in &sub.floor_reasons {
                if seen_reasons.insert(reason.clone()) {
                    merged_reasons.push(reason.clone());
                }
            }
            let replace = best
                .as_ref()
                .is_none_or(|curr| sub.composite_score > curr.composite_score);
            if replace {
                best = Some(sub);
            }
        }

        let mut report = match best {
            Some(r) => r,
            None => self.graph.analyze_neighborhood(None, max_nodes)?,
        };
        report.non_benign_floor |= any_floor;
        report.floor_reasons = merged_reasons;
        Ok(report)
    }

    async fn probe_models_health(&self) {
        match self.client.fetch_models().await {
            Ok(_) => self.breaker.record_success().await,
            Err(
                TriageError::Transport(_)
                | TriageError::RemoteStatus {
                    status: 429 | 500..=599,
                    ..
                },
            ) => {
                if self.breaker.is_degraded() {
                    self.breaker.trip_degraded_immediately().await;
                } else {
                    self.breaker.record_failure().await;
                }
            }
            Err(_) => {}
        }
    }

    fn condense_for_endpoint(
        &self,
        report: &GraphAnomalyReport,
        candidate_events: &[EventEnvelope],
    ) -> Result<CondensedWindow, TriageError> {
        let mut pseudo = if self.client.profile().must_scrub_pii() {
            Some(SessionPseudonymizer::new()?)
        } else {
            None
        };
        self.condenser.condense_with_danger_zone(
            report,
            candidate_events,
            self.client.profile(),
            self.client.danger_zone(),
            self.hybrid_gate.as_deref(),
            pseudo.as_mut(),
        )
    }

    async fn evaluate_recovered_event(
        &self,
        ev: &EventEnvelope,
    ) -> Result<(System1Evaluation, GraphAnomalyReport, CondensedWindow, bool), TriageError> {
        let root_ent = event_root_entity(ev);
        let mut graph_report = self.graph.analyze_neighborhood(root_ent.as_ref(), 32)?;
        if graph_report.snapshot.nodes.is_empty() {
            self.graph.ingest_event_sync(ev)?;
            graph_report = self.graph.analyze_neighborhood(root_ent.as_ref(), 32)?;
        }

        let single = std::slice::from_ref(ev);
        let window = self.condense_for_endpoint(&graph_report, single)?;
        let eval = self.client.evaluate_window(&window).await?;
        let effective_floor = graph_report.non_benign_floor || ev.severity >= Severity::High;
        Ok((eval, graph_report, window, effective_floor))
    }

    async fn build_governed_verdict(
        &self,
        eval: &System1Evaluation,
        report: &GraphAnomalyReport,
        window: &CondensedWindow,
        candidate_events: &[EventEnvelope],
        effective_floor: bool,
    ) -> TriageVerdict {
        let (outcome, guard_note) = self
            .resolve_outcome_with_governance(eval, report, candidate_events, effective_floor)
            .await;

        let rationale = match guard_note {
            Some(note) => format!(
                "system1={} conf={:.3} floor={} reasons={:?} governance={note}",
                eval.outcome_label,
                eval.calibrated_confidence,
                effective_floor,
                report.floor_reasons
            ),
            None => format!(
                "system1={} conf={:.3} floor={} reasons={:?}",
                eval.outcome_label,
                eval.calibrated_confidence,
                effective_floor,
                report.floor_reasons
            ),
        };

        TriageVerdict {
            verdict_id: Uuid::now_v7(),
            event_ids: window.event_ids.clone(),
            snapshot_id: Some(window.snapshot_id),
            outcome,
            confidence: eval.calibrated_confidence,
            model_id: eval.model_id.clone(),
            calibrated: self.client.profile().calibrated,
            prompt_sha256: eval.prompt_sha256.clone(),
            rule_ids: report.floor_reasons.clone(),
            rationale,
            created_at: Utc::now(),
        }
    }

    async fn resolve_outcome_with_governance(
        &self,
        eval: &System1Evaluation,
        report: &GraphAnomalyReport,
        candidate_events: &[EventEnvelope],
        effective_floor: bool,
    ) -> (TriageOutcome, Option<String>) {
        match eval.outcome_label.as_str() {
            "benign" => {
                if effective_floor {
                    (
                        TriageOutcome::EscalateStage2,
                        Some("non_benign_floor_override".to_owned()),
                    )
                } else {
                    (TriageOutcome::Benign, None)
                }
            }
            "immediate_containment" => {
                self.evaluate_containment_governance(eval, report, candidate_events)
                    .await
            }
            "escalate_stage2" => (TriageOutcome::EscalateStage2, None),
            _ => {
                if effective_floor {
                    (
                        TriageOutcome::EscalateStage2,
                        Some("non_benign_floor_insufficient_override".to_owned()),
                    )
                } else {
                    (TriageOutcome::HumanReviewBacklog, None)
                }
            }
        }
    }

    async fn evaluate_containment_governance(
        &self,
        eval: &System1Evaluation,
        report: &GraphAnomalyReport,
        candidate_events: &[EventEnvelope],
    ) -> (TriageOutcome, Option<String>) {
        if self.is_kill_switch_tripped() {
            return (
                TriageOutcome::HumanReviewBacklog,
                Some("kill_switch_tripped".to_owned()),
            );
        }
        if self.breaker.is_degraded() {
            return (
                TriageOutcome::HumanReviewBacklog,
                Some("system1_degraded".to_owned()),
            );
        }
        if !self.client.profile().calibrated {
            return (
                TriageOutcome::EscalateStage2,
                Some("uncalibrated_stage1_profile".to_owned()),
            );
        }

        let effective_profile = self.effective_security_profile();
        let targets = collect_involved_targets(&report.snapshot, candidate_events);
        if targets.is_empty() {
            return (
                TriageOutcome::EscalateStage2,
                Some("no_identifiable_target".to_owned()),
            );
        }

        let tenant_scope = effective_tenant_scope(candidate_events);
        let profile_engine =
            SecurityProfileEngine::new(effective_profile, self.protected_assets.clone());
        let attestation = self.client.profile().runtime_attestation(
            Some(eval.calibrated_confidence),
            false,
            tenant_scope.clone(),
        );

        let now = Utc::now();
        let session_id = format!("stage1-{}", report.snapshot.snapshot_id);
        for target in &targets {
            let ctx = ActionPolicyContext::low_reversible(
                "containment.triage_auto",
                target,
                Some(BALANCED_MAX_TTL_SECS),
                true,
            )
            .with_attestation(&attestation);

            match profile_engine.evaluate(&ctx) {
                PolicyDecision::AllowAutonomous { .. } => {}
                PolicyDecision::RequireHumanApproval { reason, .. } => {
                    return (TriageOutcome::EscalateStage2, Some(reason));
                }
                PolicyDecision::Deny { reason, .. } => {
                    return (TriageOutcome::EscalateStage2, Some(reason));
                }
            }

            if let Some(gate) = &self.approval_gate {
                let Ok(req) = ApprovalRequest::new(
                    "containment.triage_auto",
                    serde_json::json!({
                        "target": target,
                        "ttl_secs": BALANCED_MAX_TTL_SECS,
                    }),
                    target,
                    &session_id,
                    BlastRadiusTier::LowReversible,
                    "auto_ttl_rollback",
                    effective_profile,
                    now,
                    now + TimeDelta::seconds(BALANCED_MAX_TTL_SECS as i64),
                ) else {
                    return (
                        TriageOutcome::EscalateStage2,
                        Some("invalid_approval_request_target".to_owned()),
                    );
                };

                match gate.evaluate_with_attestation(&req, &attestation).await {
                    Ok(Some(_ticket)) => {}
                    Ok(None) => {
                        return (
                            TriageOutcome::EscalateStage2,
                            Some("approval_gate_requires_human_approval".to_owned()),
                        );
                    }
                    Err(CoreError::KillSwitchActive) => {
                        return (
                            TriageOutcome::HumanReviewBacklog,
                            Some("kill_switch_tripped".to_owned()),
                        );
                    }
                    Err(err) => {
                        return (TriageOutcome::EscalateStage2, Some(err.to_string()));
                    }
                }
            }
        }

        (TriageOutcome::ImmediateContainment, None)
    }

    fn effective_security_profile(&self) -> SecurityProfile {
        match (self.security_profile, &self.approval_gate) {
            (Some(explicit), Some(gate)) => stricter_profile(explicit, gate.active_profile()),
            (Some(explicit), None) => explicit,
            (None, Some(gate)) => gate.active_profile(),
            (None, None) => SecurityProfile::Balanced,
        }
    }

    fn is_kill_switch_tripped(&self) -> bool {
        self.kill_switch.as_ref().is_some_and(|ks| ks.is_tripped())
            || self
                .approval_gate
                .as_ref()
                .is_some_and(|g| g.sync_kill_switch().is_err())
    }

    async fn persist_verdict(
        &self,
        verdict: &TriageVerdict,
        window: &CondensedWindow,
    ) -> Result<(), TriageError> {
        let (incident_status, rollback_token, outbox_kind) = match verdict.outcome {
            TriageOutcome::Benign => return Ok(()),
            TriageOutcome::EscalateStage2 => (
                IncidentStatus::Open,
                None,
                Some(OutboxKind::Stage2Escalation),
            ),
            TriageOutcome::ImmediateContainment => (
                IncidentStatus::Open,
                Some(format!("rb-stage1-{}", verdict.verdict_id)),
                Some(OutboxKind::ContainmentCommand),
            ),
            TriageOutcome::HumanReviewBacklog => (IncidentStatus::HumanReviewBacklog, None, None),
        };

        if let Some(store) = &self.sqlite {
            let rec = incident_record_for_verdict(verdict, window, incident_status, rollback_token);
            store.upsert_incident(&rec)?;
        }
        if let (Some(kind), Some(outbox)) = (outbox_kind, &self.outbox) {
            outbox.enqueue(kind, OutboxPayload::Escalation(verdict.clone()))?;
        }
        if let Some(bus) = &self.bus {
            bus.publish(BusMessage::new(
                BusPriority::P0,
                BusPayload::Escalation(verdict.clone()),
            ))
            .await?;
        }
        Ok(())
    }

    async fn handle_outage_window(
        &self,
        window: &CondensedWindow,
        candidate_events: &[EventEnvelope],
        effective_floor: bool,
        reason: &str,
    ) -> Result<TriageVerdict, TriageError> {
        let has_medium_events = candidate_events
            .iter()
            .any(|e| e.severity == Severity::Medium);

        // Non-floor Medium bursts spill cleanly to redb `DurableOutbox` when an outbox is attached;
        // Critical/High and `non_benign_floor` windows pin directly to `HumanReviewBacklog`.
        if !effective_floor
            && has_medium_events
            && let Some(outbox) = &self.outbox
        {
            let mut spilled = 0usize;
            for ev in candidate_events {
                if ev.severity == Severity::Medium {
                    let msg =
                        BusMessage::new(BusPriority::P1, BusPayload::Event(Box::new(ev.clone())));
                    outbox.enqueue(OutboxKind::ControlSignal, OutboxPayload::BusMessage(msg))?;
                    spilled += 1;
                }
            }
            let detail = format!(
                "spilled {spilled} Medium events to redb DurableOutbox during outage: {reason}"
            );
            return Ok(self.degraded_verdict(window, effective_floor, &detail));
        }

        let verdict = self.degraded_verdict(window, effective_floor, reason);
        self.persist_verdict(&verdict, window).await?;
        Ok(verdict)
    }

    fn degraded_verdict(
        &self,
        window: &CondensedWindow,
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

fn incident_record_for_verdict(
    verdict: &TriageVerdict,
    window: &CondensedWindow,
    status: IncidentStatus,
    rollback_token: Option<String>,
) -> IncidentRecord {
    let tenant_scope = if window.tenant_scope.trim().is_empty() {
        "unknown".to_owned()
    } else {
        window.tenant_scope.clone()
    };
    let summary = if verdict.rationale.trim().is_empty() {
        format!("Stage 1 verdict {:?}", verdict.outcome)
    } else {
        verdict.rationale.clone()
    };
    IncidentRecord {
        incident_id: verdict.verdict_id,
        created_at: verdict.created_at,
        updated_at: verdict.created_at,
        tenant_scope,
        severity: window.max_severity,
        status,
        title: format!("Stage 1 {:?} ({})", verdict.outcome, verdict.model_id),
        summary,
        verdict: Some(verdict.clone()),
        event_ids: verdict.event_ids.clone(),
        rollback_token,
    }
}

fn stricter_profile(a: SecurityProfile, b: SecurityProfile) -> SecurityProfile {
    let rank = |p: SecurityProfile| match p {
        SecurityProfile::Strict => 0_u8,
        SecurityProfile::Balanced => 1_u8,
        SecurityProfile::Flexible => 2_u8,
    };
    if rank(a) <= rank(b) { a } else { b }
}

fn effective_tenant_scope(events: &[EventEnvelope]) -> String {
    if events.is_empty() {
        return "prod".to_owned();
    }
    for ev in events {
        let norm = ev.tenant_scope.trim().to_ascii_lowercase();
        if norm != "canary" && norm != "lab" {
            return ev.tenant_scope.clone();
        }
    }
    events[0].tenant_scope.clone()
}

#[derive(Debug)]
struct RootCandidate {
    entity: EntityRef,
    is_forwarded: bool,
    max_severity: Severity,
    has_rule_or_mitre: bool,
    first_seen_idx: usize,
}

fn event_root_entity(ev: &EventEnvelope) -> Option<EntityRef> {
    ev.host_id
        .as_ref()
        .map(|h| h.trim())
        .filter(|h| !h.is_empty())
        .map(|h| EntityRef {
            kind: EntityKind::Host,
            id: h.to_owned(),
            label: h.to_owned(),
            attributes: Default::default(),
        })
        .or_else(|| ev.entities.first().cloned())
        .or_else(|| {
            ev.network_tuple.as_ref().map(|nt| EntityRef {
                kind: EntityKind::Ip,
                id: nt.src_ip.to_string(),
                label: nt.src_ip.to_string(),
                attributes: Default::default(),
            })
        })
}

fn collect_batch_roots(forwarded: &[EventEnvelope], events: &[EventEnvelope]) -> Vec<EntityRef> {
    let forwarded_ids: HashSet<Uuid> = forwarded.iter().map(|ev| ev.event_id).collect();
    let mut by_key: HashMap<(EntityKind, String), usize> = HashMap::new();
    let mut candidates: Vec<RootCandidate> = Vec::new();

    for (idx, ev) in events.iter().chain(forwarded.iter()).enumerate() {
        let Some(ent) = event_root_entity(ev) else {
            continue;
        };
        let is_fwd = idx >= events.len() || forwarded_ids.contains(&ev.event_id);
        let has_signal =
            !ev.mitre_tactics.is_empty() || ev.entities.iter().any(|e| e.kind == EntityKind::Rule);
        let key = (ent.kind, ent.id.clone());
        if let Some(&slot) = by_key.get(&key) {
            let entry = &mut candidates[slot];
            entry.is_forwarded |= is_fwd;
            entry.max_severity = entry.max_severity.max(ev.severity);
            entry.has_rule_or_mitre |= has_signal;
        } else {
            let slot = candidates.len();
            by_key.insert(key, slot);
            candidates.push(RootCandidate {
                entity: ent,
                is_forwarded: is_fwd,
                max_severity: ev.severity,
                has_rule_or_mitre: has_signal,
                first_seen_idx: idx,
            });
        }
    }

    candidates.sort_by(|a, b| {
        b.is_forwarded
            .cmp(&a.is_forwarded)
            .then_with(|| b.max_severity.cmp(&a.max_severity))
            .then_with(|| b.has_rule_or_mitre.cmp(&a.has_rule_or_mitre))
            .then_with(|| a.first_seen_idx.cmp(&b.first_seen_idx))
    });
    candidates.into_iter().map(|c| c.entity).collect()
}

fn collect_involved_targets(
    snapshot: &EntityGraphSnapshot,
    events: &[EventEnvelope],
) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut push = |raw: &str| {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_ascii_lowercase()) {
            out.push(trimmed.to_owned());
        }
    };

    if let Some(root) = &snapshot.root_entity {
        push(&root.id);
        push(&root.label);
    }
    for node in &snapshot.nodes {
        match node.kind {
            EntityKind::Host | EntityKind::Ip | EntityKind::Domain => {
                push(&node.id);
                push(&node.label);
            }
            EntityKind::Process => push(&node.label),
            _ => {}
        }
    }
    for ev in events {
        if let Some(host) = &ev.host_id {
            push(host);
        }
        if let Some(tuple) = &ev.network_tuple {
            push(&tuple.src_ip.to_string());
            push(&tuple.dst_ip.to_string());
        }
        for ent in &ev.entities {
            if matches!(
                ent.kind,
                EntityKind::Host | EntityKind::Ip | EntityKind::Domain
            ) {
                push(&ent.id);
                push(&ent.label);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr};

    use ikshaka_core::{EventEnvelopeInput, NetworkTuple, RedactionState, SourceKind};

    use super::*;

    #[test]
    fn collect_involved_targets_extracts_hosts_ips_and_domains_without_duplicates() {
        let now = Utc::now();
        let ev = EventEnvelope::new(EventEnvelopeInput {
            ingest_ts: now,
            source_ts: now,
            source_kind: SourceKind::Suricata,
            source_instance: "suricata-01".to_owned(),
            host_id: Some("dc-01.corp.local".to_owned()),
            tenant_scope: "prod".to_owned(),
            severity: Severity::Medium,
            confidence: 0.9,
            entities: vec![EntityRef {
                kind: EntityKind::Domain,
                id: "c2.example".to_owned(),
                label: "c2.example".to_owned(),
                attributes: BTreeMap::new(),
            }],
            network_tuple: Some(NetworkTuple {
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
                src_port: 50000,
                dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                dst_port: 443,
                proto: "tcp".to_owned(),
                flow_id: None,
            }),
            process_ctx: None,
            mitre_tactics: Vec::new(),
            raw_ref: None,
            trace_id: None,
            span_id: None,
            redaction_state: RedactionState::RawLocal,
        })
        .unwrap();
        let snap = EntityGraphSnapshot {
            snapshot_id: Uuid::now_v7(),
            captured_at: now,
            window_secs: 60,
            root_entity: None,
            nodes: Vec::new(),
            edges: Vec::new(),
            anomaly_score: 0.0,
            truncated: false,
        };
        let targets = collect_involved_targets(&snap, &[ev]);
        assert!(targets.contains(&"dc-01.corp.local".to_owned()));
        assert!(targets.contains(&"10.0.0.5".to_owned()));
        assert!(targets.contains(&"198.51.100.10".to_owned()));
        assert!(targets.contains(&"c2.example".to_owned()));
    }

    #[test]
    fn mixed_tenant_scope_never_relaxes_to_canary() {
        let now = Utc::now();
        let mk = |scope: &str| {
            EventEnvelope::new(EventEnvelopeInput {
                ingest_ts: now,
                source_ts: now,
                source_kind: SourceKind::Otel,
                source_instance: "otel-01".to_owned(),
                host_id: Some("h1".to_owned()),
                tenant_scope: scope.to_owned(),
                severity: Severity::Medium,
                confidence: 0.9,
                entities: Vec::new(),
                network_tuple: None,
                process_ctx: None,
                mitre_tactics: Vec::new(),
                raw_ref: None,
                trace_id: None,
                span_id: None,
                redaction_state: RedactionState::RawLocal,
            })
            .unwrap()
        };
        assert_eq!(effective_tenant_scope(&[mk("canary"), mk("prod")]), "prod");
        assert_eq!(effective_tenant_scope(&[mk("canary"), mk("lab")]), "canary");
    }

    #[test]
    fn collect_batch_roots_prioritizes_forwarded_severity_and_signal_over_suppressed_noise() {
        let now = Utc::now();
        let mk_host = |host: &str, sev: Severity, with_mitre: bool| {
            EventEnvelope::new(EventEnvelopeInput {
                ingest_ts: now,
                source_ts: now,
                source_kind: SourceKind::Otel,
                source_instance: "otel-01".to_owned(),
                host_id: Some(host.to_owned()),
                tenant_scope: "prod".to_owned(),
                severity: sev,
                confidence: 0.9,
                entities: Vec::new(),
                network_tuple: None,
                process_ctx: None,
                mitre_tactics: if with_mitre {
                    vec!["lateral-movement".to_owned()]
                } else {
                    Vec::new()
                },
                raw_ref: None,
                trace_id: None,
                span_id: None,
                redaction_state: RedactionState::RawLocal,
            })
            .unwrap()
        };

        let mut events: Vec<EventEnvelope> = (0..70)
            .map(|i| mk_host(&format!("suppressed-{i:02}"), Severity::Info, false))
            .collect();
        let fwd_low_mitre = mk_host("fwd-low-mitre", Severity::Low, true);
        let fwd_low_plain = mk_host("fwd-low-plain", Severity::Low, false);
        let fwd_med = mk_host("fwd-med", Severity::Medium, false);
        let fwd_crit = mk_host("fwd-crit", Severity::Critical, false);
        events.push(fwd_low_plain.clone());
        events.push(fwd_low_mitre.clone());
        events.push(fwd_med.clone());
        events.push(fwd_crit.clone());

        let forwarded = vec![fwd_low_plain, fwd_low_mitre, fwd_med, fwd_crit];
        let ranked = collect_batch_roots(&forwarded, &events);
        assert_eq!(ranked.len(), 74);
        assert_eq!(ranked[0].id, "fwd-crit");
        assert_eq!(ranked[1].id, "fwd-med");
        assert_eq!(ranked[2].id, "fwd-low-mitre");
        assert_eq!(ranked[3].id, "fwd-low-plain");
        assert!(
            ranked
                .iter()
                .take(MAX_BATCH_ROOTS)
                .any(|r| r.id == "fwd-med")
        );
    }
}
