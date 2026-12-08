use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use ikshaka_bus::{DurableOutbox, KillSwitchAbortReport, OutboxEntry, OutboxKind, OutboxPayload};
use ikshaka_core::{CoreError, KillSwitch, Severity, TriageOutcome, TriageVerdict};
use ikshaka_graph::GraphAnomalyReport;
use ikshaka_policy::AtomicKillSwitch;
use serde::{Deserialize, Serialize};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

use crate::{InvestigateError, MAX_CONCURRENT_STAGE2_SESSIONS};

/// Scheduling priority tuple `(severity, anomaly_score, lateral_hops, age)` for Stage 2 escalations.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EscalationPriority {
    pub severity: Severity,
    pub anomaly_score: f64,
    pub lateral_hops: usize,
    pub enqueued_at: DateTime<Utc>,
}

impl EscalationPriority {
    /// Creates a validated escalation priority record (sanitizing non-finite anomaly scores to `0.0`).
    pub fn new(
        severity: Severity,
        anomaly_score: f64,
        lateral_hops: usize,
        enqueued_at: DateTime<Utc>,
    ) -> Self {
        let sanitized = if anomaly_score.is_finite() {
            anomaly_score.max(0.0)
        } else {
            0.0
        };
        Self {
            severity,
            anomaly_score: sanitized,
            lateral_hops,
            enqueued_at,
        }
    }

    /// Derives priority metadata directly from a Stage 1 [`GraphAnomalyReport`].
    pub fn from_graph_report(
        severity: Severity,
        report: &GraphAnomalyReport,
        enqueued_at: DateTime<Utc>,
    ) -> Self {
        Self::new(
            severity,
            report.stage2_priority_score,
            report.vector.max_lateral_hops,
            enqueued_at,
        )
    }
}

#[derive(Debug, Clone)]
struct QueuedEscalation {
    outbox_id: Uuid,
    seq: u64,
    verdict: TriageVerdict,
    priority: EscalationPriority,
}

impl PartialEq for QueuedEscalation {
    fn eq(&self, other: &Self) -> bool {
        self.outbox_id == other.outbox_id && self.seq == other.seq
    }
}

impl Eq for QueuedEscalation {}

impl PartialOrd for QueuedEscalation {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for QueuedEscalation {
    fn cmp(&self, other: &Self) -> Ordering {
        self.priority
            .severity
            .cmp(&other.priority.severity)
            .then_with(|| {
                let a = if self.priority.anomaly_score.is_finite() {
                    self.priority.anomaly_score
                } else {
                    0.0
                };
                let b = if other.priority.anomaly_score.is_finite() {
                    other.priority.anomaly_score
                } else {
                    0.0
                };
                a.total_cmp(&b)
            })
            .then_with(|| self.priority.lateral_hops.cmp(&other.priority.lateral_hops))
            // Earlier `enqueued_at` (older wait age) has higher priority.
            .then_with(|| other.priority.enqueued_at.cmp(&self.priority.enqueued_at))
            // Deterministic FIFO tie-breaker by monotonic outbox sequence.
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

/// RAII claim handle binding a bounded `tokio::sync::Semaphore` permit to a claimed
/// `DurableOutbox` Stage 2 escalation entry.
pub struct ClaimedEscalation {
    entry: OutboxEntry,
    verdict: TriageVerdict,
    priority: EscalationPriority,
    _permit: OwnedSemaphorePermit,
    outbox: Arc<DurableOutbox>,
}

impl ClaimedEscalation {
    /// Returns the durable outbox entry UUID.
    pub fn outbox_id(&self) -> Uuid {
        self.entry.id
    }

    /// Returns the persisted outbox entry metadata.
    pub fn entry(&self) -> &OutboxEntry {
        &self.entry
    }

    /// Returns the claimed Stage 1 triage verdict.
    pub fn verdict(&self) -> &TriageVerdict {
        &self.verdict
    }

    /// Returns the priority metadata used to schedule this escalation.
    pub fn priority(&self) -> &EscalationPriority {
        &self.priority
    }

    /// Acknowledges completion in `DurableOutbox` and releases the concurrency semaphore slot.
    pub fn ack(self) -> Result<OutboxEntry, InvestigateError> {
        Ok(self.outbox.ack(self.entry.id)?)
    }
}

/// Bounded Stage 2 escalation scheduler backed by `tokio::sync::Semaphore`,
/// `DurableOutbox` (`redb`), and `AtomicKillSwitch`.
pub struct Stage2InvestigatorPool {
    max_concurrent_sessions: usize,
    semaphore: Arc<Semaphore>,
    outbox: Arc<DurableOutbox>,
    kill_switch: Arc<AtomicKillSwitch>,
    queue: Mutex<BinaryHeap<QueuedEscalation>>,
}

impl Stage2InvestigatorPool {
    /// Creates a bounded investigator pool (`1..=MAX_CONCURRENT_STAGE2_SESSIONS`).
    pub fn new(
        max_concurrent_sessions: usize,
        outbox: Arc<DurableOutbox>,
        kill_switch: Arc<AtomicKillSwitch>,
    ) -> Result<Self, InvestigateError> {
        if max_concurrent_sessions == 0 || max_concurrent_sessions > MAX_CONCURRENT_STAGE2_SESSIONS
        {
            return Err(InvestigateError::Validation {
                field: "max_concurrent_sessions".to_owned(),
                reason: format!("must be within 1..={MAX_CONCURRENT_STAGE2_SESSIONS}"),
            });
        }
        Ok(Self {
            max_concurrent_sessions,
            semaphore: Arc::new(Semaphore::new(max_concurrent_sessions)),
            outbox,
            kill_switch,
            queue: Mutex::new(BinaryHeap::new()),
        })
    }

    /// Returns the configured maximum concurrent Stage 2 sessions.
    pub fn max_concurrent_sessions(&self) -> usize {
        self.max_concurrent_sessions
    }

    /// Returns the currently available concurrency semaphore permits.
    pub fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    /// Returns the number of pending escalations currently scheduled in the priority queue.
    pub fn pending_count(&self) -> usize {
        self.queue.lock().map(|q| q.len()).unwrap_or(0)
    }

    /// Persists a Stage 1 escalation verdict atomically to `DurableOutbox` and schedules it
    /// by `(severity, anomaly_score, lateral_hops, age)`.
    pub fn enqueue_escalation(
        &self,
        verdict: TriageVerdict,
        priority: EscalationPriority,
    ) -> Result<OutboxEntry, InvestigateError> {
        if self.kill_switch.is_tripped() {
            return Err(InvestigateError::KillSwitchActive);
        }
        let entry = self.outbox.enqueue_escalation(verdict.clone())?;
        let item = QueuedEscalation {
            outbox_id: entry.id,
            seq: entry.seq,
            verdict,
            priority,
        };
        let mut guard = self
            .queue
            .lock()
            .map_err(|_| CoreError::Internal("investigator pool queue lock poisoned".to_owned()))?;
        guard.push(item);
        Ok(entry)
    }

    /// Re-populates the priority queue from unacknowledged `Stage2Escalation` entries in `DurableOutbox`.
    pub fn recover_pending_from_outbox(&self) -> Result<usize, InvestigateError> {
        let _ = self.outbox.requeue_in_flight()?;
        let unacked = self.outbox.recover_unacked()?;
        let mut guard = self
            .queue
            .lock()
            .map_err(|_| CoreError::Internal("investigator pool queue lock poisoned".to_owned()))?;
        let existing_ids: std::collections::HashSet<Uuid> =
            guard.iter().map(|i| i.outbox_id).collect();
        let mut recovered = 0usize;
        for entry in unacked {
            if entry.kind == OutboxKind::Stage2Escalation
                && !existing_ids.contains(&entry.id)
                && let OutboxPayload::Escalation(verdict) = entry.payload
            {
                let fallback_severity = match verdict.outcome {
                    TriageOutcome::ImmediateContainment => Severity::Critical,
                    TriageOutcome::EscalateStage2 => Severity::High,
                    TriageOutcome::HumanReviewBacklog => Severity::Medium,
                    TriageOutcome::Benign => Severity::Info,
                };
                let priority = EscalationPriority::new(
                    fallback_severity,
                    verdict.confidence,
                    0,
                    entry.created_at,
                );
                guard.push(QueuedEscalation {
                    outbox_id: entry.id,
                    seq: entry.seq,
                    verdict,
                    priority,
                });
                recovered += 1;
            }
        }
        Ok(recovered)
    }

    /// Attempts to claim the highest-priority pending escalation without waiting on semaphore permits.
    pub fn try_claim_next(&self) -> Result<Option<ClaimedEscalation>, InvestigateError> {
        if self.kill_switch.is_tripped() {
            return Err(InvestigateError::KillSwitchActive);
        }
        let Ok(permit) = self.semaphore.clone().try_acquire_owned() else {
            return Ok(None);
        };
        self.claim_popped_with_permit(permit)
    }

    /// Claims the highest-priority pending escalation, waiting for a bounded semaphore permit
    /// while aborting immediately if `AtomicKillSwitch` is asserted.
    pub async fn claim_next(&self) -> Result<Option<ClaimedEscalation>, InvestigateError> {
        if self.kill_switch.is_tripped() {
            return Err(InvestigateError::KillSwitchActive);
        }
        if self.pending_count() == 0 {
            return Ok(None);
        }
        let mut halt_rx = self.kill_switch.subscribe();
        let permit = tokio::select! {
            biased;
            _ = halt_rx.recv() => return Err(InvestigateError::KillSwitchActive),
            res = self.semaphore.clone().acquire_owned() => {
                res.map_err(|_| CoreError::Internal("investigator pool semaphore closed".to_owned()))?
            }
        };
        self.claim_popped_with_permit(permit)
    }

    fn claim_popped_with_permit(
        &self,
        permit: OwnedSemaphorePermit,
    ) -> Result<Option<ClaimedEscalation>, InvestigateError> {
        if self.kill_switch.is_tripped() {
            return Err(InvestigateError::KillSwitchActive);
        }
        let next = {
            let mut guard = self.queue.lock().map_err(|_| {
                CoreError::Internal("investigator pool queue lock poisoned".to_owned())
            })?;
            guard.pop()
        };
        let Some(item) = next else {
            return Ok(None);
        };
        let entry = self.outbox.claim(item.outbox_id)?;
        Ok(Some(ClaimedEscalation {
            entry,
            verdict: item.verdict,
            priority: item.priority,
            _permit: permit,
            outbox: Arc::clone(&self.outbox),
        }))
    }

    /// Acknowledges an outbox escalation entry directly by UUID (`Pending`/`InFlight` -> `Acked`).
    pub fn ack(&self, outbox_id: Uuid) -> Result<OutboxEntry, InvestigateError> {
        Ok(self.outbox.ack(outbox_id)?)
    }

    /// Atomically marks every `Pending` outbox escalation `AbortedByKillSwitch` and clears
    /// pending entries from the scheduler queue when `KillSwitch` is tripped.
    pub fn abort_pending_by_kill_switch(&self) -> Result<KillSwitchAbortReport, InvestigateError> {
        if !self.kill_switch.is_tripped() {
            return Err(InvestigateError::PolicyViolation {
                rule: "pool.kill_switch_required".to_owned(),
                reason: "abort_pending_by_kill_switch requires KillSwitch to be tripped".to_owned(),
            });
        }
        let halt = self
            .kill_switch
            .last_signal()
            .ok_or(InvestigateError::KillSwitchActive)?;
        {
            let mut guard = self.queue.lock().map_err(|_| {
                CoreError::Internal("investigator pool queue lock poisoned".to_owned())
            })?;
            guard.clear();
        }
        Ok(self.outbox.abort_pending_on_kill_switch(&halt)?)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use chrono::TimeDelta;
    use ikshaka_bus::OutboxStatus;
    use ikshaka_core::KillTriggerSource;

    use super::*;

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn temp_outbox(label: &str) -> (TempDirGuard, Arc<DurableOutbox>) {
        let dir = TempDirGuard(
            std::env::temp_dir().join(format!("ikshaka-pool-{label}-{}", Uuid::now_v7())),
        );
        std::fs::create_dir_all(&dir.0).expect("create temp dir");
        let outbox = DurableOutbox::open(dir.0.join("pool.redb")).expect("open outbox");
        (dir, Arc::new(outbox))
    }

    fn make_verdict(label: &str) -> TriageVerdict {
        TriageVerdict {
            verdict_id: Uuid::now_v7(),
            event_ids: vec![Uuid::now_v7()],
            snapshot_id: Some(Uuid::now_v7()),
            outcome: TriageOutcome::EscalateStage2,
            confidence: 0.88,
            model_id: "kev-9b".to_owned(),
            calibrated: true,
            prompt_sha256: "a".repeat(64),
            rule_ids: vec![label.to_owned()],
            rationale: format!("rationale:{label}"),
            created_at: Utc::now(),
        }
    }

    #[tokio::test]
    async fn pool_enforces_semaphore_bounds_priority_order_and_outbox_ack() {
        let (_dir, outbox) = temp_outbox("priority-semaphore");
        let ks = Arc::new(AtomicKillSwitch::new());

        assert!(matches!(
            Stage2InvestigatorPool::new(0, outbox.clone(), ks.clone()),
            Err(InvestigateError::Validation { .. })
        ));
        assert!(matches!(
            Stage2InvestigatorPool::new(
                MAX_CONCURRENT_STAGE2_SESSIONS + 1,
                outbox.clone(),
                ks.clone()
            ),
            Err(InvestigateError::Validation { .. })
        ));

        let pool = Stage2InvestigatorPool::new(2, outbox.clone(), ks).expect("pool(2)");
        let t0 = Utc::now();

        // Enqueue in scrambled order to verify exact `(severity, anomaly_score, lateral_hops, age)` order.
        let v_med = make_verdict("medium");
        let v_high_older = make_verdict("high-older");
        let v_high_newer = make_verdict("high-newer");
        let v_high_hops = make_verdict("high-more-hops");
        let v_crit = make_verdict("critical");

        pool.enqueue_escalation(
            v_med,
            EscalationPriority::new(Severity::Medium, 0.99, 5, t0),
        )
        .expect("enqueue medium");
        pool.enqueue_escalation(
            v_high_newer,
            EscalationPriority::new(Severity::High, 0.75, 1, t0 + TimeDelta::seconds(5)),
        )
        .expect("enqueue high newer");
        pool.enqueue_escalation(
            v_high_older,
            EscalationPriority::new(Severity::High, 0.75, 1, t0),
        )
        .expect("enqueue high older");
        pool.enqueue_escalation(
            v_high_hops,
            EscalationPriority::new(Severity::High, 0.75, 3, t0 + TimeDelta::seconds(10)),
        )
        .expect("enqueue high hops");
        pool.enqueue_escalation(
            v_crit,
            EscalationPriority::new(Severity::Critical, 0.40, 0, t0 + TimeDelta::seconds(20)),
        )
        .expect("enqueue critical");

        assert_eq!(pool.pending_count(), 5);
        assert_eq!(pool.available_permits(), 2);

        // Claim 1: Critical wins despite lower anomaly score and younger age.
        let c1 = pool
            .try_claim_next()
            .expect("claim 1")
            .expect("slot 1 available");
        assert_eq!(c1.verdict().rule_ids, vec!["critical"]);
        assert_eq!(pool.available_permits(), 1);

        // Claim 2: High with more lateral hops (3 > 1) wins next.
        let c2 = pool
            .try_claim_next()
            .expect("claim 2")
            .expect("slot 2 available");
        assert_eq!(c2.verdict().rule_ids, vec!["high-more-hops"]);
        assert_eq!(pool.available_permits(), 0);

        // Semaphore(2) saturated -> 3rd non-blocking claim returns None without touching outbox.
        assert!(pool.try_claim_next().expect("saturated").is_none());
        assert_eq!(pool.pending_count(), 3);

        // Ack c1 frees 1 permit and compacts outbox entry.
        let acked1 = c1.ack().expect("ack c1");
        assert_eq!(acked1.status, OutboxStatus::Acked);
        assert_eq!(pool.available_permits(), 1);

        // Next claim: High older beats High newer (same score & hops, older age).
        let c3 = pool
            .claim_next()
            .await
            .expect("claim 3")
            .expect("slot freed");
        assert_eq!(c3.verdict().rule_ids, vec!["high-older"]);

        c2.ack().expect("ack c2");
        c3.ack().expect("ack c3");

        let c4 = pool.try_claim_next().expect("claim 4").expect("high newer");
        assert_eq!(c4.verdict().rule_ids, vec!["high-newer"]);
        let c5 = pool.try_claim_next().expect("claim 5").expect("medium");
        assert_eq!(c5.verdict().rule_ids, vec!["medium"]);
        c4.ack().expect("ack c4");
        c5.ack().expect("ack c5");

        assert_eq!(pool.pending_count(), 0);
        assert_eq!(outbox.active_count().expect("active count"), 0);
        assert_eq!(outbox.acked_count().expect("acked count"), 5);
    }

    #[tokio::test]
    async fn pool_aborts_pending_outbox_entries_and_blocks_claims_on_kill_switch() {
        let (_dir, outbox) = temp_outbox("kill-switch");
        let ks = Arc::new(AtomicKillSwitch::new());
        let pool = Stage2InvestigatorPool::new(2, outbox.clone(), ks.clone()).expect("pool");

        let now = Utc::now();
        let e1 = pool
            .enqueue_escalation(
                make_verdict("in-flight"),
                EscalationPriority::new(Severity::Critical, 0.95, 2, now),
            )
            .expect("enqueue 1");
        let e2 = pool
            .enqueue_escalation(
                make_verdict("pending-abort"),
                EscalationPriority::new(Severity::High, 0.80, 1, now),
            )
            .expect("enqueue 2");

        let claimed = pool.try_claim_next().expect("claim e1").expect("e1");
        assert_eq!(claimed.outbox_id(), e1.id);

        ks.trigger(
            KillTriggerSource::HotkeyCtrlShiftK,
            Some("operator-alice".to_owned()),
            "emergency halt".to_owned(),
        );

        let report = pool
            .abort_pending_by_kill_switch()
            .expect("abort pending on kill switch");
        assert_eq!(report.aborted_pending.len(), 1);
        assert_eq!(report.aborted_pending[0].id, e2.id);
        assert_eq!(
            report.aborted_pending[0].status,
            OutboxStatus::AbortedByKillSwitch
        );
        assert_eq!(report.active_in_flight.len(), 1);
        assert_eq!(report.active_in_flight[0].id, e1.id);
        assert_eq!(pool.pending_count(), 0);

        assert!(matches!(
            pool.enqueue_escalation(
                make_verdict("post-halt"),
                EscalationPriority::new(Severity::High, 0.9, 0, now)
            ),
            Err(InvestigateError::KillSwitchActive)
        ));
        assert!(matches!(
            pool.claim_next().await,
            Err(InvestigateError::KillSwitchActive)
        ));

        drop(claimed);
    }
}
