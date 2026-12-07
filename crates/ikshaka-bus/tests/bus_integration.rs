use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use ikshaka_bus::{
    BusConfig, ControlSignal, DurableOutbox, DurableP0Status, OutboxKind, OutboxStatus,
    PriorityEventBus,
};
use ikshaka_core::{
    ActuatorKind, ApprovalRequest, ApprovalScope, ApprovalTicket, BlastRadiusTier, BusMessage,
    BusPayload, BusPriority, ContainmentIntent, CoreError, EntityKind, EntityRef, EventBus,
    EventEnvelope, EventEnvelopeInput, HaltSignal, KillTriggerSource, RedactionState,
    SecurityProfile, Severity, SourceKind, TriageOutcome, TriageVerdict,
};
use tokio::sync::broadcast::error::TryRecvError;
use uuid::Uuid;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("ikshaka-bus-{}", Uuid::now_v7()));
        fs::create_dir_all(&path).expect("create temp test directory");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn make_event(severity: Severity, label: &str) -> EventEnvelope {
    let now = Utc::now();
    EventEnvelope::new(EventEnvelopeInput {
        ingest_ts: now,
        source_ts: now,
        source_kind: SourceKind::Otel,
        source_instance: "otel-collector-01".to_owned(),
        host_id: Some("host-01".to_owned()),
        tenant_scope: "prod-corp".to_owned(),
        severity,
        confidence: 0.95,
        entities: vec![EntityRef {
            kind: EntityKind::Host,
            id: label.to_owned(),
            label: label.to_owned(),
            attributes: BTreeMap::new(),
        }],
        network_tuple: None,
        process_ctx: None,
        mitre_tactics: vec!["TA0011".to_owned()],
        raw_ref: None,
        trace_id: None,
        span_id: None,
        redaction_state: RedactionState::RawLocal,
    })
    .expect("valid test event envelope")
}

fn make_verdict(tag: &str, outcome: TriageOutcome) -> TriageVerdict {
    TriageVerdict {
        verdict_id: Uuid::now_v7(),
        event_ids: vec![Uuid::now_v7()],
        snapshot_id: Some(Uuid::now_v7()),
        outcome,
        confidence: 0.91,
        model_id: "kev-4b".to_owned(),
        calibrated: true,
        prompt_sha256: "a".repeat(64),
        rule_ids: vec![tag.to_owned()],
        rationale: format!("escalation-{tag}"),
        created_at: Utc::now(),
    }
}

fn make_containment(target: &str) -> ContainmentIntent {
    ContainmentIntent {
        intent_id: Uuid::now_v7(),
        actuator_kind: ActuatorKind::HostFirewall,
        operation_kind: "containment.block_ip".to_owned(),
        target: target.to_owned(),
        ttl_secs: Some(900),
        rollback_token: format!("rb-{target}"),
        parameters: BTreeMap::new(),
        ticket_id: Some(Uuid::now_v7()),
    }
}

#[tokio::test]
async fn ing_03_stress_10000_info_interleaved_with_50_critical_delivers_and_persists_all_p0() {
    let temp = TempDirGuard::new();
    let db_path = temp.path().join("ing03.redb");
    let bus = PriorityEventBus::open(BusConfig::with_channel_capacity(256), &db_path)
        .expect("open PriorityEventBus");
    let bus_port: &dyn EventBus = &bus;

    let mut stage3_rx = bus.subscribe_stage3();
    let mut expected_p0_ids = Vec::with_capacity(50);

    for idx in 0..10_000_u32 {
        if idx % 200 == 0 && expected_p0_ids.len() < 50 {
            let crit_num = expected_p0_ids.len();
            let env = make_event(Severity::Critical, &format!("crit-{crit_num}"));
            let msg = BusMessage::new(BusPriority::P0, BusPayload::Event(Box::new(env)));
            expected_p0_ids.push(msg.id);
            bus_port
                .publish(msg)
                .await
                .expect("publish P0 critical alert");
        }
        let info_env = make_event(Severity::Info, &format!("info-{idx}"));
        let info_msg = BusMessage::new(BusPriority::P2, BusPayload::Event(Box::new(info_env)));
        bus_port
            .publish(info_msg)
            .await
            .expect("publish P2 info telemetry");
    }
    assert_eq!(expected_p0_ids.len(), 50);

    // P2 overload must shed deterministically without dropping P0.
    let shed_count = bus_port.telemetry_shed_count();
    assert!(
        shed_count > 0,
        "expected telemetry_shed_count > 0 under 10k overload"
    );
    assert_eq!(shed_count, 10_000 - 256);

    // Verify P0 arrives strictly ahead of buffered P2 on EventBus::recv.
    let mut delivered_p0_ids = Vec::with_capacity(50);
    for _ in 0..50 {
        let msg = bus_port.recv().await.expect("recv P0").expect("P0 message");
        assert_eq!(msg.priority, BusPriority::P0);
        delivered_p0_ids.push(msg.id);
    }
    assert_eq!(delivered_p0_ids, expected_p0_ids);

    // Remaining buffered P2 items (256) drain cleanly.
    let mut drained_p2 = 0usize;
    bus.close();
    while let Some(msg) = bus_port.recv().await.expect("drain remaining") {
        assert_eq!(msg.priority, BusPriority::P2);
        drained_p2 += 1;
    }
    assert_eq!(drained_p2, 256);

    // Stage 3 broadcast stream received all 50 P0 alerts plus TelemetryShed warning(s).
    let mut stage3_p0_ids = HashSet::new();
    let mut saw_shed_warning = false;
    loop {
        match stage3_rx.try_recv() {
            Ok(msg) => match msg.payload {
                BusPayload::Event(env) if env.severity == Severity::Critical => {
                    stage3_p0_ids.insert(msg.id);
                }
                BusPayload::TelemetryShed { dropped_count, .. } => {
                    assert!(dropped_count > 0);
                    saw_shed_warning = true;
                }
                _ => {}
            },
            Err(TryRecvError::Empty | TryRecvError::Closed) => break,
            Err(TryRecvError::Lagged(skipped)) => {
                panic!("Stage 3 broadcast unexpectedly lagged by {skipped} messages");
            }
        }
    }
    assert!(saw_shed_warning, "Stage 3 must receive TelemetryShed");
    assert_eq!(stage3_p0_ids.len(), 50);

    // Reopen redb from disk BEFORE acking: all 50/50 un-acked Delivered P0 alerts recover and replay!
    drop(bus);
    let reopened = PriorityEventBus::open(BusConfig::with_channel_capacity(256), &db_path)
        .expect("reopen redb bus");
    let durable = reopened
        .durable_p0_records()
        .expect("read durable P0 records");
    assert_eq!(durable.len(), 50);
    let persisted_ids: Vec<Uuid> = durable.iter().map(|r| r.message.id).collect();
    assert_eq!(persisted_ids, expected_p0_ids);
    assert!(durable.iter().all(|r| r.status == DurableP0Status::Spilled));

    for expected_id in &expected_p0_ids {
        let msg = reopened
            .recv()
            .await
            .expect("replay un-acked P0")
            .expect("P0 message");
        assert_eq!(msg.id, *expected_id);
        reopened.ack_p0(msg.id).await.expect("ack P0 alert");
    }
    assert!(
        reopened
            .durable_p0_records()
            .expect("compacted P0 records")
            .is_empty()
    );
    assert_eq!(reopened.p0_acked_count().expect("p0 acked count"), 50);

    // Reopen again after ack: compacted acked rows do not replay.
    drop(reopened);
    let after_ack = PriorityEventBus::open(BusConfig::with_channel_capacity(256), &db_path)
        .expect("reopen after ack");
    assert_eq!(after_ack.p0_acked_count().expect("p0 acked count"), 50);
    assert!(after_ack.durable_p0_records().expect("empty").is_empty());
    after_ack.close();
    assert!(after_ack.recv().await.expect("no replay").is_none());
}

#[tokio::test]
async fn p1_medium_alerts_spill_to_bounded_redb_at_80_percent_and_drain_in_order() {
    let temp = TempDirGuard::new();
    let db_path = temp.path().join("p1-spill.redb");
    let config = BusConfig {
        channel_capacity: 10,
        p1_spill_threshold_pct: 80,
        max_p1_spill_entries: 12,
        control_broadcast_capacity: 32,
        stage3_broadcast_capacity: 64,
        shed_notify_interval: 1,
    };
    let bus = PriorityEventBus::open(config.clone(), &db_path).expect("open P1 spill bus");

    // 80% of capacity 10 = 8 in RAM; items 8..20 spill to redb (12 spilled).
    let mut published_ids = Vec::with_capacity(22);
    for idx in 0..20 {
        let env = make_event(Severity::Medium, &format!("med-{idx}"));
        let msg = BusMessage::new(BusPriority::P1, BusPayload::Event(Box::new(env)));
        published_ids.push(msg.id);
        bus.publish(msg).await.expect("publish P1 within spill cap");
    }

    assert_eq!(bus.queue_depths().p1_ram, 8);
    assert_eq!(bus.p1_spill_count(), 12);
    assert_eq!(bus.p1_spill_redb_len().expect("redb spill table len"), 12);

    // 21st message exceeds bounded redb spill WAL cap (12) and fails closed.
    let overflow_msg = BusMessage::new(
        BusPriority::P1,
        BusPayload::Event(Box::new(make_event(Severity::Medium, "overflow"))),
    );
    let err = bus
        .publish(overflow_msg)
        .await
        .expect_err("bounded P1 spill WAL must reject beyond max_p1_spill_entries");
    assert!(matches!(err, CoreError::CapacityExceeded { limit: 12, .. }));

    // Drain 8 RAM items + 2 spilled items (10 total) so spill WAL drops to 10/12.
    let mut drained_ids = Vec::new();
    for _ in 0..10 {
        let msg = bus.recv().await.expect("recv P1").expect("P1 message");
        drained_ids.push(msg.id);
    }
    assert_eq!(bus.queue_depths().p1_ram, 0);
    assert_eq!(bus.p1_spill_count(), 10);

    // Publish 2 more while spill backlog > 0 -> appends behind spilled entries to keep FIFO order.
    for idx in 20..22 {
        let env = make_event(Severity::Medium, &format!("med-{idx}"));
        let msg = BusMessage::new(BusPriority::P1, BusPayload::Event(Box::new(env)));
        published_ids.push(msg.id);
        bus.publish(msg)
            .await
            .expect("publish additional P1 into spill backlog");
    }
    assert_eq!(bus.p1_spill_count(), 12);

    // Drop & reopen to verify spilled P1 WAL survives restart and drains cleanly.
    drop(bus);
    let reopened = PriorityEventBus::open(config, &db_path).expect("reopen P1 spill bus");
    assert_eq!(reopened.p1_spill_count(), 12);
    for _ in 0..12 {
        let msg = reopened
            .recv()
            .await
            .expect("drain spilled P1")
            .expect("spilled P1");
        drained_ids.push(msg.id);
    }

    assert_eq!(drained_ids, published_ids);
    assert_eq!(reopened.p1_spill_count(), 0);
    assert_eq!(reopened.p1_spill_redb_len().expect("empty spill"), 0);

    // Once spill WAL is empty, new P1 alerts return to RAM below 80%.
    let fresh = BusMessage::new(
        BusPriority::P1,
        BusPayload::Event(Box::new(make_event(Severity::Medium, "fresh-ram"))),
    );
    let fresh_id = fresh.id;
    reopened.publish(fresh).await.expect("publish P1 to RAM");
    assert_eq!(reopened.queue_depths().p1_ram, 1);
    assert_eq!(reopened.p1_spill_count(), 0);
    let got = reopened.recv().await.expect("recv fresh").expect("fresh");
    assert_eq!(got.id, fresh_id);
}

#[tokio::test]
async fn p0_control_watch_broadcast_and_priority_promotion_never_shed_under_p2_saturation() {
    let temp = TempDirGuard::new();
    let db_path = temp.path().join("control.redb");
    let bus = PriorityEventBus::open(BusConfig::with_channel_capacity(4), &db_path)
        .expect("open control bus");

    let mut halt_watch = bus.subscribe_halt();
    let mut control_rx = bus.subscribe_control();
    assert!(halt_watch.borrow().is_none());

    // Saturate P2 completely.
    for idx in 0..50 {
        let info = make_event(Severity::Info, &format!("flood-{idx}"));
        bus.publish(BusMessage::new(
            BusPriority::P2,
            BusPayload::Event(Box::new(info)),
        ))
        .await
        .expect("P2 flood");
    }
    assert_eq!(bus.telemetry_shed_count(), 46);

    // Send a Critical event mislabeled as P2 -> must promote to P0 and not be shed.
    let mislabeled_crit = make_event(Severity::Critical, "promoted-crit");
    let promoted_id = mislabeled_crit.event_id;
    bus.publish(BusMessage::new(
        BusPriority::P2,
        BusPayload::Event(Box::new(mislabeled_crit)),
    ))
    .await
    .expect("promoted P0");

    // Send ApprovalRequest and ApprovalTicket on P0 control path.
    let now = Utc::now();
    let req = ApprovalRequest::new(
        "containment.block_ip",
        serde_json::json!({"ip": "198.51.100.7"}),
        "198.51.100.7",
        "sess-1",
        BlastRadiusTier::LowReversible,
        "Unblock IP",
        SecurityProfile::Balanced,
        now,
        now + chrono::TimeDelta::minutes(5),
    )
    .expect("valid request");
    let ticket = ApprovalTicket::issue(
        &req,
        ApprovalScope::AllowOnce,
        now + chrono::TimeDelta::minutes(5),
        "alice",
        now,
    )
    .expect("valid ticket");

    bus.publish(BusMessage::new(
        BusPriority::P2,
        BusPayload::ApprovalRequest(req.clone()),
    ))
    .await
    .expect("publish approval request");
    bus.publish(BusMessage::new(
        BusPriority::P2,
        BusPayload::ApprovalTicket(ticket.clone()),
    ))
    .await
    .expect("publish approval ticket");

    // Trigger HaltSignal on un-sheddable P0 watch/broadcast path.
    let halt = HaltSignal {
        signal_id: Uuid::now_v7(),
        triggered_at: Utc::now(),
        source: KillTriggerSource::HotkeyCtrlShiftK,
        operator_id: Some("alice".to_owned()),
        reason: "Emergency halt".to_owned(),
    };
    bus.publish(BusMessage::new(
        BusPriority::P0,
        BusPayload::Halt(halt.clone()),
    ))
    .await
    .expect("publish halt");

    halt_watch.changed().await.expect("halt watch updated");
    assert_eq!(halt_watch.borrow().as_ref(), Some(&halt));
    assert!(bus.is_kill_switch_active());

    assert_eq!(
        control_rx.recv().await.expect("ctrl 1"),
        ControlSignal::ApprovalRequest(req)
    );
    assert_eq!(
        control_rx.recv().await.expect("ctrl 2"),
        ControlSignal::ApprovalTicket(ticket)
    );
    assert_eq!(
        control_rx.recv().await.expect("ctrl 3"),
        ControlSignal::Halt(halt)
    );

    // First received message from EventBus::recv is the promoted Critical P0 event.
    let first = bus.recv().await.expect("recv").expect("promoted P0");
    assert_eq!(first.priority, BusPriority::P0);
    match first.payload {
        BusPayload::Event(env) => assert_eq!(env.event_id, promoted_id),
        other => panic!("expected promoted critical Event, got {other:?}"),
    }
}

#[tokio::test]
async fn p0_overflow_above_channel_capacity_survives_crash_reopen_and_delivers_all() {
    let temp = TempDirGuard::new();
    let db_path = temp.path().join("p0-overflow.redb");
    let bus = PriorityEventBus::open(BusConfig::with_channel_capacity(4), &db_path)
        .expect("open small bus");

    let mut ids = Vec::new();
    for idx in 0..12 {
        let msg = BusMessage::new(
            BusPriority::P0,
            BusPayload::Event(Box::new(make_event(Severity::High, &format!("high-{idx}")))),
        );
        ids.push(msg.id);
        bus.publish(msg)
            .await
            .expect("publish P0 beyond capacity 4");
    }
    assert_eq!(bus.queue_depths().p0_ram, 4);
    assert_eq!(bus.queue_depths().p0_overflow, 8);

    // Simulate process crash before recv(): drop and reopen from disk.
    drop(bus);
    let reopened =
        PriorityEventBus::open(BusConfig::with_channel_capacity(4), &db_path).expect("reopen bus");
    reopened.close();

    let mut recovered_ids = Vec::new();
    while let Some(msg) = reopened.recv().await.expect("recv recovered P0") {
        recovered_ids.push(msg.id);
    }
    assert_eq!(recovered_ids, ids);
}

#[test]
fn durable_outbox_crash_recovery_replays_unacked_in_order_and_aborts_pending_on_kill_switch() {
    let temp = TempDirGuard::new();
    let db_path = temp.path().join("outbox.redb");

    let outbox = DurableOutbox::open(&db_path).expect("open outbox");

    let e1 = outbox
        .enqueue_escalation(make_verdict("esc-1", TriageOutcome::EscalateStage2))
        .expect("enqueue e1");
    let e2 = outbox
        .enqueue_containment(make_containment("198.51.100.10"))
        .expect("enqueue e2");
    let e3 = outbox
        .enqueue_escalation(make_verdict("esc-3", TriageOutcome::EscalateStage2))
        .expect("enqueue e3");
    let e4 = outbox
        .enqueue_containment(make_containment("198.51.100.20"))
        .expect("enqueue e4");

    assert_eq!(e1.kind, OutboxKind::Stage2Escalation);
    assert_eq!(e2.kind, OutboxKind::ContainmentCommand);

    // Claim and ack e1 -> compacted from active storage, must not replay.
    let claimed_1 = outbox.claim_next().expect("claim_next").expect("e1");
    assert_eq!(claimed_1.id, e1.id);
    assert_eq!(claimed_1.status, OutboxStatus::InFlight);
    let acked_1 = outbox.ack(e1.id).expect("ack e1");
    assert_eq!(acked_1.status, OutboxStatus::Acked);
    assert_eq!(outbox.acked_count().expect("acked count"), 1);

    // Double-ack and claim-after-ack fail closed after compaction.
    assert!(matches!(outbox.ack(e1.id), Err(CoreError::NotFound { .. })));
    assert!(matches!(
        outbox.claim(e1.id),
        Err(CoreError::NotFound { .. })
    ));

    // Missing UUID returns NotFound.
    assert!(matches!(
        outbox.claim(Uuid::now_v7()),
        Err(CoreError::NotFound { .. })
    ));

    // Claim e2 (left InFlight across simulated crash!); e3 and e4 remain Pending.
    let claimed_2 = outbox.claim(e2.id).expect("claim e2");
    assert_eq!(claimed_2.status, OutboxStatus::InFlight);
    assert!(matches!(
        outbox.claim(e2.id),
        Err(CoreError::Conflict { .. })
    ));

    // Drop and reopen outbox to simulate crash recovery.
    drop(outbox);
    let reopened = DurableOutbox::open(&db_path).expect("reopen outbox");

    let unacked = reopened.recover_unacked().expect("recover unacked");
    let unacked_ids: Vec<Uuid> = unacked.iter().map(|entry| entry.id).collect();
    assert_eq!(unacked_ids, vec![e2.id, e3.id, e4.id]);
    assert_eq!(unacked[0].status, OutboxStatus::InFlight);
    assert_eq!(unacked[1].status, OutboxStatus::Pending);
    assert_eq!(unacked[2].status, OutboxStatus::Pending);

    // Requeue stale InFlight -> Pending for clean ordered re-claim.
    let requeued = reopened
        .requeue_in_flight()
        .expect("requeue stale in-flight");
    assert_eq!(requeued.len(), 1);
    assert_eq!(requeued[0].id, e2.id);

    // Re-claim e2 as InFlight, leave e3 & e4 Pending, then trigger KillSwitch abort.
    let reclaimed_2 = reopened.claim_next().expect("claim_next").expect("e2");
    assert_eq!(reclaimed_2.id, e2.id);

    let halt = HaltSignal {
        signal_id: Uuid::now_v7(),
        triggered_at: Utc::now(),
        source: KillTriggerSource::HotkeyF12,
        operator_id: Some("operator-bob".to_owned()),
        reason: "False positive flood".to_owned(),
    };
    let report = reopened
        .abort_pending_on_kill_switch(&halt)
        .expect("abort pending on kill switch");

    assert_eq!(report.halt_signal_id, halt.signal_id);
    assert_eq!(
        report
            .aborted_pending
            .iter()
            .map(|e| e.id)
            .collect::<Vec<_>>(),
        vec![e3.id, e4.id]
    );
    assert_eq!(
        report
            .active_in_flight
            .iter()
            .map(|e| e.id)
            .collect::<Vec<_>>(),
        vec![e2.id]
    );

    // Claiming/acking aborted entries must fail closed with KillSwitchActive.
    assert!(matches!(
        reopened.claim(e3.id),
        Err(CoreError::KillSwitchActive)
    ));
    assert!(matches!(
        reopened.ack(e4.id),
        Err(CoreError::KillSwitchActive)
    ));

    // Verify AbortedByKillSwitch persists across reopen and does not replay as pending.
    drop(reopened);
    let after_abort = DurableOutbox::open(&db_path).expect("reopen after abort");
    let persisted_e3 = after_abort.get(e3.id).expect("get e3").expect("e3 exists");
    assert_eq!(persisted_e3.status, OutboxStatus::AbortedByKillSwitch);
    assert_eq!(persisted_e3.halt_signal_id, Some(halt.signal_id));

    let still_unacked = after_abort.recover_unacked().expect("recover unacked");
    assert_eq!(
        still_unacked.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![e2.id]
    );

    // Verify payload deserializes intact for containment intent and compacted all_entries excludes acked e1.
    let e2_persisted = after_abort.get(e2.id).expect("get e2").expect("e2 exists");
    assert_eq!(e2_persisted.payload, e2.payload);
    assert_eq!(after_abort.all_entries().expect("all entries").len(), 3);
    assert_eq!(after_abort.acked_count().expect("acked count"), 1);

    // Once in-flight e2 is compensated and acked, unacked queue is empty and acked count increments.
    after_abort.ack(e2.id).expect("ack compensated e2");
    assert_eq!(after_abort.acked_count().expect("acked count"), 2);
    assert_eq!(after_abort.active_count().expect("active count"), 0);
    assert!(
        after_abort
            .recover_unacked()
            .expect("empty unacked")
            .is_empty()
    );
}

#[tokio::test]
async fn priority_bus_kill_switch_trigger_aborts_pending_outbox_entries() {
    let temp = TempDirGuard::new();
    let bus = PriorityEventBus::open(BusConfig::default(), temp.path().join("bus-ks.redb"))
        .expect("open bus");

    let mut halt_watch = bus.subscribe_halt();
    let esc = bus
        .outbox()
        .enqueue_escalation(make_verdict("ks-1", TriageOutcome::EscalateStage2))
        .expect("enqueue escalation");

    let halt = HaltSignal {
        signal_id: Uuid::now_v7(),
        triggered_at: Utc::now(),
        source: KillTriggerSource::CliCommand,
        operator_id: Some("soc-lead".to_owned()),
        reason: "Stop all dispatches".to_owned(),
    };
    let report = bus
        .trigger_kill_switch(halt.clone())
        .await
        .expect("trigger kill switch");

    assert_eq!(report.aborted_pending.len(), 1);
    assert_eq!(report.aborted_pending[0].id, esc.id);
    assert!(bus.is_kill_switch_active());

    halt_watch.changed().await.expect("watch changed");
    assert_eq!(halt_watch.borrow().as_ref(), Some(&halt));

    let fetched = bus
        .outbox()
        .get(esc.id)
        .expect("get aborted entry")
        .expect("entry present");
    assert_eq!(fetched.status, OutboxStatus::AbortedByKillSwitch);
}

#[tokio::test]
async fn config_validation_directory_open_and_concurrent_consumer_wakeup_work() {
    let temp = TempDirGuard::new();

    assert!(matches!(
        PriorityEventBus::open(BusConfig::with_channel_capacity(0), temp.path().join("bad")),
        Err(CoreError::Validation { .. })
    ));
    assert!(matches!(
        PriorityEventBus::open(
            BusConfig {
                p1_spill_threshold_pct: 0,
                ..BusConfig::default()
            },
            temp.path().join("bad2")
        ),
        Err(CoreError::Validation { .. })
    ));
    assert!(matches!(
        PriorityEventBus::open(BusConfig::default(), Path::new("")),
        Err(CoreError::Validation { .. })
    ));

    // Directory path opens `ikshaka-bus.redb` cleanly inside the directory.
    let bus = std::sync::Arc::new(
        PriorityEventBus::open(BusConfig::with_channel_capacity(32), temp.path())
            .expect("open bus in directory"),
    );
    assert!(temp.path().join("ikshaka-bus.redb").is_file());

    // Spawn consumer waiting on empty bus, then publish across priorities and close.
    let consumer_bus = std::sync::Arc::clone(&bus);
    let consumer = tokio::spawn(async move {
        let mut received = Vec::new();
        while let Some(msg) = consumer_bus.recv().await.expect("recv") {
            received.push(msg.id);
        }
        received
    });

    tokio::task::yield_now().await;
    let m1 = BusMessage::new(
        BusPriority::P1,
        BusPayload::Event(Box::new(make_event(Severity::Medium, "wake-p1"))),
    );
    let m2 = BusMessage::new(
        BusPriority::P0,
        BusPayload::Event(Box::new(make_event(Severity::Critical, "wake-p0"))),
    );
    bus.publish(m1.clone()).await.expect("publish p1");
    bus.publish(m2.clone()).await.expect("publish p0");
    bus.close();

    let got = consumer.await.expect("consumer join");
    assert_eq!(got.len(), 2);
    assert!(got.contains(&m1.id));
    assert!(got.contains(&m2.id));
}

#[tokio::test]
async fn p1_capacity_exceeded_does_not_broadcast_to_stage3() {
    let temp = TempDirGuard::new();
    let config = BusConfig {
        channel_capacity: 5,
        p1_spill_threshold_pct: 80,
        max_p1_spill_entries: 2,
        control_broadcast_capacity: 16,
        stage3_broadcast_capacity: 32,
        shed_notify_interval: 1,
    };
    let bus = PriorityEventBus::open(config, temp.path().join("p1-stage3.redb")).expect("open bus");

    // Fill RAM to 80% (4/5) and spill WAL to 2/2.
    for idx in 0..6 {
        let msg = BusMessage::new(
            BusPriority::P1,
            BusPayload::Event(Box::new(make_event(Severity::Medium, &format!("ok-{idx}")))),
        );
        bus.publish(msg).await.expect("within p1 capacity");
    }

    // Subscribe AFTER filling; next P1 exceeds max_p1_spill_entries and must fail closed
    // without broadcasting any rejected copy onto Stage 3.
    let mut stage3_rx = bus.subscribe_stage3();
    let rejected = BusMessage::new(
        BusPriority::P1,
        BusPayload::Event(Box::new(make_event(Severity::Medium, "rejected-p1"))),
    );
    let err = bus
        .publish(rejected)
        .await
        .expect_err("must fail with CapacityExceeded");
    assert!(matches!(err, CoreError::CapacityExceeded { limit: 2, .. }));
    assert!(matches!(stage3_rx.try_recv(), Err(TryRecvError::Empty)));
}

#[tokio::test]
async fn recv_is_cancel_safe_across_tokio_select_for_p0_and_spilled_items() {
    let temp = TempDirGuard::new();
    let bus = PriorityEventBus::open(
        BusConfig::with_channel_capacity(2),
        temp.path().join("cancel.redb"),
    )
    .expect("open bus");

    let mut expected_ids = Vec::new();
    // 4 P0 messages (2 in RAM triggering mark_p0_delivered, 2 spilled triggering pop_next_spilled_p0)
    for idx in 0..4 {
        let msg = BusMessage::new(
            BusPriority::P0,
            BusPayload::Event(Box::new(make_event(
                Severity::Critical,
                &format!("p0-{idx}"),
            ))),
        );
        expected_ids.push(msg.id);
        bus.publish(msg).await.expect("publish p0");
    }
    // 3 P1 messages (1 in RAM, 2 spilled at >=80% of cap 2 triggering pop_p1_spill)
    for idx in 0..3 {
        let msg = BusMessage::new(
            BusPriority::P1,
            BusPayload::Event(Box::new(make_event(Severity::Medium, &format!("p1-{idx}")))),
        );
        expected_ids.push(msg.id);
        bus.publish(msg).await.expect("publish p1");
    }

    let mut received_ids = Vec::new();
    while received_ids.len() < expected_ids.len() {
        tokio::select! {
            biased;
            res = bus.recv() => {
                if let Some(msg) = res.expect("recv") {
                    received_ids.push(msg.id);
                }
            }
            _ = std::future::ready(()) => {
                // Deliberately cancel recv() on Poll::Pending mid-redb future when spawned.
            }
        }
        tokio::task::yield_now().await;
    }

    assert_eq!(received_ids, expected_ids);
}

#[test]
fn outbox_and_p0_secondary_indexes_scale_to_2000_acked_entries_without_history_scans() {
    let temp = TempDirGuard::new();
    let db_path = temp.path().join("scale-2k.redb");
    let outbox = DurableOutbox::open(&db_path).expect("open outbox");

    for idx in 0..2_000_u32 {
        let entry = outbox
            .enqueue_escalation(make_verdict(
                &format!("scale-{idx}"),
                TriageOutcome::EscalateStage2,
            ))
            .expect("enqueue scale outbox");
        let claimed = outbox.claim_next().expect("claim_next").expect("entry");
        assert_eq!(claimed.id, entry.id);
        outbox.ack(entry.id).expect("ack scale outbox");
    }

    assert_eq!(outbox.acked_count().expect("acked count"), 2_000);
    assert_eq!(outbox.active_count().expect("active count"), 0);
    assert!(outbox.all_entries().expect("compacted entries").is_empty());

    // Enqueue 1 fresh entry and verify claim_next pops immediately via secondary seq index.
    let fresh = outbox
        .enqueue_containment(make_containment("203.0.113.55"))
        .expect("enqueue fresh");
    let start = std::time::Instant::now();
    let claimed_fresh = outbox.claim_next().expect("claim fresh").expect("fresh");
    assert_eq!(claimed_fresh.id, fresh.id);
    assert!(start.elapsed() < std::time::Duration::from_secs(1));
    outbox.ack(fresh.id).expect("ack fresh");
}

#[tokio::test]
async fn p0_spilled_scale_2000_acked_compacts_and_replays_cleanly() {
    let temp = TempDirGuard::new();
    let db_path = temp.path().join("scale-p0-2k.redb");
    let bus = PriorityEventBus::open(BusConfig::with_channel_capacity(4), &db_path)
        .expect("open scale bus");

    // 4 items enter P0 RAM and 2,000 items spill into P0_SPILLED_SEQS.
    let mut expected_ids = Vec::with_capacity(2_004);
    for idx in 0..2_004_u32 {
        let msg = BusMessage::new(
            BusPriority::P0,
            BusPayload::Event(Box::new(make_event(
                Severity::Critical,
                &format!("p0-s-{idx}"),
            ))),
        );
        expected_ids.push(msg.id);
        bus.publish(msg).await.expect("publish p0");
    }
    assert_eq!(bus.queue_depths().p0_overflow, 2_000);

    for expected_id in &expected_ids {
        let got = bus.recv().await.expect("recv p0").expect("msg");
        assert_eq!(got.id, *expected_id);
        bus.ack_p0(got.id).await.expect("ack p0");
    }

    assert_eq!(bus.p0_acked_count().expect("p0 acked"), 2_004);
    assert_eq!(bus.p0_active_count().expect("p0 active"), 0);
    assert!(bus.durable_p0_records().expect("compacted").is_empty());

    // Push 4 into RAM + 1 spilled, then time the spilled pop to verify zero history scan.
    for idx in 0..5_u32 {
        let extra = BusMessage::new(
            BusPriority::P0,
            BusPayload::Event(Box::new(make_event(
                Severity::Critical,
                &format!("p0-tail-{idx}"),
            ))),
        );
        bus.publish(extra).await.expect("publish tail p0");
    }
    let start = std::time::Instant::now();
    for _ in 0..5 {
        let got = bus.recv().await.expect("recv tail").expect("tail");
        bus.ack_p0(got.id).await.expect("ack tail");
    }
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
    assert_eq!(bus.p0_acked_count().expect("p0 acked final"), 2_009);
}
