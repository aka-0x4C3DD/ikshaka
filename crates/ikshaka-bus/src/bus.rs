use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use ikshaka_core::{
    ApprovalRequest, ApprovalTicket, BoxFuture, BusMessage, BusPayload, BusPriority, CoreError,
    EventBus, HaltSignal, Severity, TriageOutcome,
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Mutex, Notify, broadcast, mpsc, watch};
use tracing::warn;
use uuid::Uuid;

use crate::outbox::{
    DurableOutbox, DurableP0Record, DurableP0Status, KillSwitchAbortReport, open_database,
    storage_err,
};

/// Configuration for [`PriorityEventBus`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BusConfig {
    /// Bounded capacity for each priority `mpsc` queue (`P0`, `P1`, `P2`).
    pub channel_capacity: usize,
    /// RAM occupancy percentage (`1..=100`) at which `P1` spills to `redb`.
    pub p1_spill_threshold_pct: usize,
    /// Maximum entries retained in the bounded `P1` `redb` spill WAL.
    pub max_p1_spill_entries: usize,
    /// Capacity for the un-sheddable `P0` control `broadcast` channel.
    pub control_broadcast_capacity: usize,
    /// Capacity for the Stage 3 subscriber `broadcast` stream.
    pub stage3_broadcast_capacity: usize,
    /// Emit `TelemetryShed` on drop #1 and every `shed_notify_interval` drops.
    pub shed_notify_interval: u64,
}

impl Default for BusConfig {
    fn default() -> Self {
        Self {
            channel_capacity: 256,
            p1_spill_threshold_pct: 80,
            max_p1_spill_entries: 10_000,
            control_broadcast_capacity: 256,
            stage3_broadcast_capacity: 256,
            shed_notify_interval: 256,
        }
    }
}

impl BusConfig {
    /// Builds a default config with an explicit per-priority RAM channel capacity.
    pub fn with_channel_capacity(channel_capacity: usize) -> Self {
        Self {
            channel_capacity,
            control_broadcast_capacity: channel_capacity.max(256),
            stage3_broadcast_capacity: channel_capacity.max(256),
            ..Self::default()
        }
    }

    fn validate(&self) -> Result<(), CoreError> {
        for (field, val) in [
            ("channel_capacity", self.channel_capacity),
            ("max_p1_spill_entries", self.max_p1_spill_entries),
            (
                "control_broadcast_capacity",
                self.control_broadcast_capacity,
            ),
            ("stage3_broadcast_capacity", self.stage3_broadcast_capacity),
        ] {
            if val == 0 {
                return Err(CoreError::Validation {
                    field: field.to_owned(),
                    reason: "must be greater than zero".to_owned(),
                });
            }
        }
        if !(1..=100).contains(&self.p1_spill_threshold_pct) {
            return Err(CoreError::Validation {
                field: "p1_spill_threshold_pct".to_owned(),
                reason: "must be within 1..=100".to_owned(),
            });
        }
        if self.shed_notify_interval == 0 {
            return Err(CoreError::Validation {
                field: "shed_notify_interval".to_owned(),
                reason: "must be greater than zero".to_owned(),
            });
        }
        Ok(())
    }
}

/// Un-sheddable `P0` control messages routed to `KillSwitch` / `ApprovalGate` listeners.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlSignal {
    Halt(HaltSignal),
    ApprovalRequest(ApprovalRequest),
    ApprovalTicket(ApprovalTicket),
}

/// Snapshot of current bounded RAM and `redb` queue occupancy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BusQueueDepths {
    pub p0_ram: usize,
    pub p0_overflow: u64,
    pub p1_ram: usize,
    pub p1_spill: u64,
    pub p2_ram: usize,
    pub telemetry_shed_count: u64,
}

#[derive(Debug)]
struct P0QueueItem {
    seq: u64,
    msg: BusMessage,
}

#[derive(Debug)]
struct BusReceivers {
    p0_rx: mpsc::Receiver<P0QueueItem>,
    p1_rx: mpsc::Receiver<BusMessage>,
    p2_rx: mpsc::Receiver<BusMessage>,
}

/// Bounded multi-priority internal event bus backed by `tokio` channels and `redb`.
#[derive(Debug)]
pub struct PriorityEventBus {
    config: BusConfig,
    outbox: DurableOutbox,
    p0_tx: mpsc::Sender<P0QueueItem>,
    p1_tx: mpsc::Sender<BusMessage>,
    p2_tx: mpsc::Sender<BusMessage>,
    receivers: Mutex<BusReceivers>,
    p0_enqueue_gate: Mutex<()>,
    p1_enqueue_gate: Mutex<()>,
    halt_watch_tx: watch::Sender<Option<HaltSignal>>,
    p0_control_tx: broadcast::Sender<ControlSignal>,
    stage3_tx: broadcast::Sender<BusMessage>,
    kill_switch_active: AtomicBool,
    telemetry_shed_count: AtomicU64,
    p0_overflow_len: AtomicU64,
    p1_spill_len: AtomicU64,
    wakeup: Notify,
    closed: AtomicBool,
}

impl PriorityEventBus {
    /// Opens a persistent multi-priority bus using `path` for `redb` outbox and spill storage.
    pub fn open(config: BusConfig, path: impl AsRef<Path>) -> Result<Self, CoreError> {
        config.validate()?;
        let db = open_database(path.as_ref())?;
        let outbox = DurableOutbox::from_database(db)?;
        let initial_p0_overflow = outbox.normalize_p0_on_open()?;
        let initial_p1_spill = outbox.p1_spill_len()?;

        let (p0_tx, p0_rx) = mpsc::channel(config.channel_capacity);
        let (p1_tx, p1_rx) = mpsc::channel(config.channel_capacity);
        let (p2_tx, p2_rx) = mpsc::channel(config.channel_capacity);
        let (halt_watch_tx, _) = watch::channel(None);
        let (p0_control_tx, _) = broadcast::channel(config.control_broadcast_capacity);
        let (stage3_tx, _) = broadcast::channel(config.stage3_broadcast_capacity);

        Ok(Self {
            config,
            outbox,
            p0_tx,
            p1_tx,
            p2_tx,
            receivers: Mutex::new(BusReceivers {
                p0_rx,
                p1_rx,
                p2_rx,
            }),
            p0_enqueue_gate: Mutex::new(()),
            p1_enqueue_gate: Mutex::new(()),
            halt_watch_tx,
            p0_control_tx,
            stage3_tx,
            kill_switch_active: AtomicBool::new(false),
            telemetry_shed_count: AtomicU64::new(0),
            p0_overflow_len: AtomicU64::new(initial_p0_overflow),
            p1_spill_len: AtomicU64::new(initial_p1_spill),
            wakeup: Notify::new(),
            closed: AtomicBool::new(false),
        })
    }

    /// Returns a handle to the shared atomic `redb` durable outbox.
    pub fn outbox(&self) -> &DurableOutbox {
        &self.outbox
    }

    /// Subscribes to the un-sheddable `KillSwitch` / `HaltSignal` watch channel.
    pub fn subscribe_halt(&self) -> watch::Receiver<Option<HaltSignal>> {
        self.halt_watch_tx.subscribe()
    }

    /// Subscribes to the dedicated un-sheddable `P0` control broadcast stream.
    pub fn subscribe_control(&self) -> broadcast::Receiver<ControlSignal> {
        self.p0_control_tx.subscribe()
    }

    /// Subscribes to the Stage 3 TUI `broadcast` stream (`P0`/`P1`/UI deltas/shed warnings).
    pub fn subscribe_stage3(&self) -> broadcast::Receiver<BusMessage> {
        self.stage3_tx.subscribe()
    }

    /// Returns whether a `HaltSignal` has tripped the bus kill switch.
    pub fn is_kill_switch_active(&self) -> bool {
        self.kill_switch_active.load(Ordering::SeqCst)
    }

    /// Asserts the un-sheddable `KillSwitch`, aborts pending outbox work, and broadcasts `Halt`.
    pub async fn trigger_kill_switch(
        &self,
        halt: HaltSignal,
    ) -> Result<KillSwitchAbortReport, CoreError> {
        let report = self.apply_halt(&halt).await?;
        if !self.closed.load(Ordering::Acquire) {
            let msg = BusMessage::new(BusPriority::P0, BusPayload::Halt(halt));
            self.enqueue_p0(msg).await?;
        }
        Ok(report)
    }

    /// Marks a persisted `P0` message acknowledged in `redb`.
    pub async fn ack_p0(&self, msg_id: Uuid) -> Result<(), CoreError> {
        let outbox = self.outbox.clone();
        run_blocking(move || outbox.ack_p0(msg_id)).await
    }

    /// Reads all persisted `P0` durability records directly from `redb`.
    pub fn durable_p0_records(&self) -> Result<Vec<DurableP0Record>, CoreError> {
        self.outbox.list_p0_records()
    }

    /// Returns the atomic count of spilled `P1` messages currently in `redb`.
    pub fn p1_spill_count(&self) -> u64 {
        self.p1_spill_len.load(Ordering::Acquire)
    }

    /// Queries the live `P1` spill WAL table length in `redb`.
    pub fn p1_spill_redb_len(&self) -> Result<u64, CoreError> {
        self.outbox.p1_spill_len()
    }

    /// Returns current queue occupancy across RAM channels and `redb` spill queues.
    pub fn queue_depths(&self) -> BusQueueDepths {
        let max_cap = self.config.channel_capacity;
        BusQueueDepths {
            p0_ram: max_cap.saturating_sub(self.p0_tx.capacity()),
            p0_overflow: self.p0_overflow_len.load(Ordering::Acquire),
            p1_ram: max_cap.saturating_sub(self.p1_tx.capacity()),
            p1_spill: self.p1_spill_len.load(Ordering::Acquire),
            p2_ram: max_cap.saturating_sub(self.p2_tx.capacity()),
            telemetry_shed_count: self.telemetry_shed_count.load(Ordering::Acquire),
        }
    }

    /// Signals shutdown; `recv()` will drain remaining queued items and then return `Ok(None)`.
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.wakeup.notify_waiters();
    }

    async fn apply_halt(&self, halt: &HaltSignal) -> Result<KillSwitchAbortReport, CoreError> {
        self.kill_switch_active.store(true, Ordering::SeqCst);
        self.halt_watch_tx.send_replace(Some(halt.clone()));
        let _ = self.p0_control_tx.send(ControlSignal::Halt(halt.clone()));
        let outbox = self.outbox.clone();
        let halt_copy = halt.clone();
        run_blocking(move || outbox.abort_pending_on_kill_switch(&halt_copy)).await
    }

    async fn enqueue_p0(&self, msg: BusMessage) -> Result<(), CoreError> {
        let _guard = self.p0_enqueue_gate.lock().await;
        let has_overflow = self.p0_overflow_len.load(Ordering::Acquire) > 0;
        let outbox = self.outbox.clone();

        if !has_overflow && let Ok(permit) = self.p0_tx.try_reserve() {
            let msg_for_db = msg.clone();
            let seq =
                run_blocking(move || outbox.insert_p0(&msg_for_db, DurableP0Status::InRam)).await?;
            let _ = self.stage3_tx.send(msg.clone());
            permit.send(P0QueueItem { seq, msg });
            self.wakeup.notify_one();
            return Ok(());
        }

        let msg_for_db = msg.clone();
        run_blocking(move || outbox.insert_p0(&msg_for_db, DurableP0Status::Spilled)).await?;
        self.p0_overflow_len.fetch_add(1, Ordering::AcqRel);
        let _ = self.stage3_tx.send(msg);
        self.wakeup.notify_one();
        Ok(())
    }

    async fn enqueue_p1(&self, msg: BusMessage) -> Result<(), CoreError> {
        let _guard = self.p1_enqueue_gate.lock().await;
        let max_cap = self.p1_tx.max_capacity();
        let used = max_cap.saturating_sub(self.p1_tx.capacity());
        let threshold_hit = used * 100 >= max_cap * self.config.p1_spill_threshold_pct;
        let has_spill_backlog = self.p1_spill_len.load(Ordering::Acquire) > 0;

        let _ = self.stage3_tx.send(msg.clone());

        let spill_msg = if !threshold_hit && !has_spill_backlog {
            match self.p1_tx.try_send(msg) {
                Ok(()) => {
                    self.wakeup.notify_one();
                    return Ok(());
                }
                Err(TrySendError::Full(returned)) => returned,
                Err(TrySendError::Closed(_)) => {
                    return Err(CoreError::Transport("P1 channel closed".to_owned()));
                }
            }
        } else {
            msg
        };

        let outbox = self.outbox.clone();
        let max_spill = self.config.max_p1_spill_entries;
        let seq = run_blocking(move || outbox.push_p1_spill(&spill_msg, max_spill)).await?;
        self.p1_spill_len.fetch_add(1, Ordering::AcqRel);
        warn!(
            seq,
            used, max_cap, "P1 channel reached spill threshold; spilled Medium message to redb WAL"
        );
        self.wakeup.notify_one();
        Ok(())
    }

    fn enqueue_p2(&self, msg: BusMessage) {
        if matches!(
            msg.payload,
            BusPayload::UiDelta(_)
                | BusPayload::ChatboardPost(_)
                | BusPayload::TelemetryShed { .. }
        ) {
            let _ = self.stage3_tx.send(msg.clone());
        }

        match self.p2_tx.try_send(msg) {
            Ok(()) => self.wakeup.notify_one(),
            Err(TrySendError::Full(_) | TrySendError::Closed(_)) => {
                let dropped_count = self.telemetry_shed_count.fetch_add(1, Ordering::AcqRel) + 1;
                if dropped_count == 1
                    || dropped_count.is_multiple_of(self.config.shed_notify_interval)
                {
                    let reason = format!(
                        "P2 queue saturated (capacity {})",
                        self.config.channel_capacity
                    );
                    warn!(
                        dropped_count,
                        capacity = self.config.channel_capacity,
                        "{reason}"
                    );
                    let _ = self.stage3_tx.send(BusMessage::new(
                        BusPriority::P1,
                        BusPayload::TelemetryShed {
                            dropped_count,
                            reason,
                        },
                    ));
                }
            }
        }
    }

    async fn try_dequeue_prioritized(
        &self,
        rx: &mut BusReceivers,
    ) -> Result<Option<BusMessage>, CoreError> {
        if let Ok(item) = rx.p0_rx.try_recv() {
            let outbox = self.outbox.clone();
            let seq = item.seq;
            run_blocking(move || outbox.mark_p0_delivered(seq)).await?;
            return Ok(Some(item.msg));
        }

        if self.p0_overflow_len.load(Ordering::Acquire) > 0 {
            let outbox = self.outbox.clone();
            if let Some(msg) = run_blocking(move || outbox.pop_next_spilled_p0()).await? {
                self.p0_overflow_len.fetch_sub(1, Ordering::AcqRel);
                return Ok(Some(msg));
            }
        }

        if let Ok(msg) = rx.p1_rx.try_recv() {
            return Ok(Some(msg));
        }

        if self.p1_spill_len.load(Ordering::Acquire) > 0 {
            let outbox = self.outbox.clone();
            if let Some(msg) = run_blocking(move || outbox.pop_p1_spill()).await? {
                self.p1_spill_len.fetch_sub(1, Ordering::AcqRel);
                return Ok(Some(msg));
            }
        }

        if let Ok(msg) = rx.p2_rx.try_recv() {
            return Ok(Some(msg));
        }

        Ok(None)
    }
}

impl EventBus for PriorityEventBus {
    fn publish(&self, mut msg: BusMessage) -> BoxFuture<'_, Result<(), CoreError>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Acquire) {
                return Err(CoreError::Transport("event bus is closed".to_owned()));
            }

            let effective = normalize_priority(&msg);
            msg.priority = effective;

            match &msg.payload {
                BusPayload::Halt(halt) => {
                    self.apply_halt(halt).await?;
                }
                BusPayload::ApprovalRequest(req) => {
                    let _ = self
                        .p0_control_tx
                        .send(ControlSignal::ApprovalRequest(req.clone()));
                }
                BusPayload::ApprovalTicket(ticket) => {
                    let _ = self
                        .p0_control_tx
                        .send(ControlSignal::ApprovalTicket(ticket.clone()));
                }
                _ => {}
            }

            match effective {
                BusPriority::P0 => self.enqueue_p0(msg).await,
                BusPriority::P1 => self.enqueue_p1(msg).await,
                BusPriority::P2 => {
                    self.enqueue_p2(msg);
                    Ok(())
                }
            }
        })
    }

    fn recv(&self) -> BoxFuture<'_, Result<Option<BusMessage>, CoreError>> {
        Box::pin(async move {
            let mut rx = self.receivers.lock().await;
            loop {
                let notified = self.wakeup.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                if let Some(msg) = self.try_dequeue_prioritized(&mut rx).await? {
                    return Ok(Some(msg));
                }
                if self.closed.load(Ordering::Acquire) {
                    return Ok(None);
                }

                notified.await;
            }
        })
    }

    fn telemetry_shed_count(&self) -> u64 {
        self.telemetry_shed_count.load(Ordering::Acquire)
    }
}

fn normalize_priority(msg: &BusMessage) -> BusPriority {
    let required_floor = match &msg.payload {
        BusPayload::Halt(_) | BusPayload::ApprovalRequest(_) | BusPayload::ApprovalTicket(_) => {
            BusPriority::P0
        }
        BusPayload::Escalation(verdict)
            if matches!(
                verdict.outcome,
                TriageOutcome::EscalateStage2
                    | TriageOutcome::ImmediateContainment
                    | TriageOutcome::HumanReviewBacklog
            ) =>
        {
            BusPriority::P0
        }
        BusPayload::Event(env) => match env.severity {
            Severity::Critical | Severity::High => BusPriority::P0,
            Severity::Medium => BusPriority::P1,
            Severity::Low | Severity::Info => BusPriority::P2,
        },
        _ => BusPriority::P2,
    };
    msg.priority.min(required_floor)
}

async fn run_blocking<F, T>(work: F) -> Result<T, CoreError>
where
    F: FnOnce() -> Result<T, CoreError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|err| storage_err(format!("blocking redb task failed: {err}")))?
}
