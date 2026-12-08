use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{TimeDelta, Utc};
use ikshaka_bus::{
    BusConfig, DurableOutbox, OutboxKind, OutboxPayload, OutboxStatus, PriorityEventBus,
};
use ikshaka_core::{
    BusMessage, BusPayload, BusPriority, EntityGraphEngine, EntityKind, EntityRef, EventBus,
    EventEnvelope, EventEnvelopeInput, HaltSignal, NetworkTuple, RedactionState, SecurityProfile,
    Severity, SourceKind, System1Classifier, TriageOutcome,
};
use ikshaka_graph::SlidingEntityGraph;
use ikshaka_storage::{IncidentStatus, SqliteStore};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use uuid::Uuid;

use ikshaka_triage::{
    CircuitBreakerConfig, Stage1TriageEngine, System1Client, System1EndpointProfile,
    System1TransportConfig,
};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::now_v7()));
        fs::create_dir_all(&path).expect("create temp dir");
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

#[derive(Clone)]
struct OutageServerState {
    status_code: Arc<AtomicUsize>,
    fail_after_n_ok: Arc<AtomicUsize>,
    calls: Arc<AtomicUsize>,
    default_choice: Arc<Mutex<String>>,
}

impl OutageServerState {
    fn new(status_code: u16) -> Self {
        Self {
            status_code: Arc::new(AtomicUsize::new(usize::from(status_code))),
            fail_after_n_ok: Arc::new(AtomicUsize::new(0)),
            calls: Arc::new(AtomicUsize::new(0)),
            default_choice: Arc::new(Mutex::new("escalate_stage2".to_owned())),
        }
    }
}

async fn handle_models(State(state): State<OutageServerState>) -> (StatusCode, Json<Value>) {
    let code = state.status_code.load(Ordering::SeqCst);
    if code != 200 {
        return (
            StatusCode::from_u16(code as u16).unwrap_or(StatusCode::SERVICE_UNAVAILABLE),
            Json(json!({"detail": "systemone unavailable"})),
        );
    }
    (
        StatusCode::OK,
        Json(json!([
            {
                "name": "kev-4b",
                "description": "Kev System-1",
                "release_date": "2026-09-17"
            }
        ])),
    )
}

async fn handle_systemone(
    State(state): State<OutageServerState>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    state.calls.fetch_add(1, Ordering::SeqCst);
    let code = state.status_code.load(Ordering::SeqCst);
    if code != 200 {
        return (
            StatusCode::from_u16(code as u16).unwrap_or(StatusCode::SERVICE_UNAVAILABLE),
            Json(json!({"detail": "outage injected"})),
        );
    }

    let rem = state.fail_after_n_ok.load(Ordering::SeqCst);
    if rem > 0 {
        let prev = state.fail_after_n_ok.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 {
            state.status_code.store(503, Ordering::SeqCst);
        }
    }

    let model = body
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("kev-4b")
        .to_owned();
    let selected = state.default_choice.lock().await.clone();
    let other_prob = ((1.0_f64 - 0.95_f64) / 3.0_f64).clamp(0.0, 1.0);
    let mut answers = serde_json::Map::new();
    if let Some(qs) = body.get("questions").and_then(|v| v.as_object()) {
        if qs.contains_key("triage_verdict") {
            answers.insert(
                "triage_verdict".to_owned(),
                json!({
                    "type": "choice",
                    "choice": selected,
                    "confidence": 0.95,
                    "probabilities": {
                        "benign": if selected == "benign" { 0.95 } else { other_prob },
                        "immediate_containment": if selected == "immediate_containment" { 0.95 } else { other_prob },
                        "escalate_stage2": if selected == "escalate_stage2" { 0.95 } else { other_prob },
                        "insufficient": if selected == "insufficient" { 0.95 } else { other_prob }
                    }
                }),
            );
        }
        if qs.contains_key("is_suspicious") {
            answers.insert(
                "is_suspicious".to_owned(),
                json!({
                    "type": "noul",
                    "noul": 0.90
                }),
            );
        }
    }

    (
        StatusCode::OK,
        Json(json!({
            "model": model,
            "answers": answers,
            "usage": { "input_tokens": 200, "output_tokens": 0 }
        })),
    )
}

fn spawn_outage_server(state: OutageServerState) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route("/v1/models", get(handle_models))
        .route("/v1/systemone", post(handle_systemone))
        .with_state(state);
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind outage server");
    std_listener.set_nonblocking(true).expect("nonblocking");
    let addr = std_listener.local_addr().expect("local addr");
    let listener = TcpListener::from_std(std_listener).expect("tokio listener");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, handle)
}

fn make_event(
    host: &str,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    dst_port: u16,
    severity: Severity,
    ts: chrono::DateTime<Utc>,
) -> EventEnvelope {
    make_event_with_rule(host, src_ip, dst_ip, dst_port, severity, ts, None)
}

fn make_event_with_rule(
    host: &str,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    dst_port: u16,
    severity: Severity,
    ts: chrono::DateTime<Utc>,
    rule_id: Option<&str>,
) -> EventEnvelope {
    let mut entities = vec![
        EntityRef {
            kind: EntityKind::Host,
            id: host.to_owned(),
            label: host.to_owned(),
            attributes: BTreeMap::new(),
        },
        EntityRef {
            kind: EntityKind::Ip,
            id: Ipv4Addr::from(dst_ip).to_string(),
            label: Ipv4Addr::from(dst_ip).to_string(),
            attributes: BTreeMap::new(),
        },
    ];
    if let Some(rule) = rule_id {
        entities.push(EntityRef {
            kind: EntityKind::Rule,
            id: rule.to_owned(),
            label: rule.to_owned(),
            attributes: BTreeMap::new(),
        });
    }
    EventEnvelope::new(EventEnvelopeInput {
        ingest_ts: ts,
        source_ts: ts,
        source_kind: SourceKind::Suricata,
        source_instance: "suricata-core-01".to_owned(),
        host_id: Some(host.to_owned()),
        tenant_scope: "prod".to_owned(),
        severity,
        confidence: 0.92,
        entities,
        network_tuple: Some(NetworkTuple {
            src_ip: IpAddr::V4(Ipv4Addr::from(src_ip)),
            src_port: 50001,
            dst_ip: IpAddr::V4(Ipv4Addr::from(dst_ip)),
            dst_port,
            proto: "tcp".to_owned(),
            flow_id: None,
        }),
        process_ctx: None,
        mitre_tactics: vec!["command-and-control".to_owned()],
        raw_ref: None,
        trace_id: None,
        span_id: None,
        redaction_state: RedactionState::RawLocal,
    })
    .expect("valid EventEnvelope")
}

#[tokio::test]
async fn stg1_02_outage_pins_critical_high_spills_medium_and_drains_idempotently() {
    let state = OutageServerState::new(503);
    let (addr, srv_handle) = spawn_outage_server(state.clone());

    let tmp = TempDirGuard::new("stg1-02-outage");
    let sqlite = Arc::new(SqliteStore::open(tmp.path().join("incidents.sqlite3")).unwrap());
    let outbox = Arc::new(DurableOutbox::open(tmp.path().join("backlog.redb")).unwrap());
    let bus = Arc::new(
        PriorityEventBus::open(
            BusConfig::with_channel_capacity(64),
            tmp.path().join("bus.redb"),
        )
        .unwrap(),
    );

    let profile = System1EndpointProfile::kev_small(
        "outage-kev",
        System1TransportConfig::HttpUrl(format!("http://127.0.0.1:{}", addr.port())),
        "kev-4b",
    )
    .with_calibrated(true);
    let client = Arc::new(System1Client::new(profile, None).unwrap());
    let graph = Arc::new(SlidingEntityGraph::default());
    let engine = Stage1TriageEngine::new(client.clone(), graph.clone())
        .with_sqlite(sqlite.clone())
        .with_outbox(outbox.clone())
        .with_bus(bus.clone())
        .with_security_profile(SecurityProfile::Flexible)
        .with_circuit_breaker(CircuitBreakerConfig {
            failure_threshold: 2,
            recovery_cooldown_secs: 60,
        });

    let now = Utc::now();
    let snap = graph.snapshot(None, 32).await.unwrap();

    // Pre-existing Stage2Escalation in outbox before outage must be preserved untouched by drain!
    let pre_existing_verdict = ikshaka_core::TriageVerdict {
        verdict_id: Uuid::now_v7(),
        event_ids: vec![Uuid::now_v7()],
        snapshot_id: None,
        outcome: TriageOutcome::EscalateStage2,
        confidence: 0.90,
        model_id: "kev-4b".to_owned(),
        calibrated: true,
        prompt_sha256: "b".repeat(64),
        rule_ids: vec!["pre-existing".to_owned()],
        rationale: "existing stage2 item".to_owned(),
        created_at: now,
    };
    let pre_entry = outbox
        .enqueue_escalation(pre_existing_verdict.clone())
        .unwrap();

    // 1. Two Critical/High events trip the circuit breaker (503) -> HumanReviewBacklog pinned in SqliteStore + P0 bus!
    let crit_ev = make_event(
        "srv-crit-01",
        [10, 50, 0, 12],
        [203, 0, 113, 10],
        443,
        Severity::Critical,
        now,
    );
    let high_ev = make_event(
        "srv-high-02",
        [10, 50, 0, 13],
        [203, 0, 113, 11],
        443,
        Severity::High,
        now + TimeDelta::milliseconds(10),
    );

    let v1 = engine.classify(&snap, &[crit_ev]).await.unwrap();
    assert_eq!(v1.outcome, TriageOutcome::HumanReviewBacklog);
    assert!(!engine.is_degraded());

    let v2 = engine.classify(&snap, &[high_ev]).await.unwrap();
    assert_eq!(v2.outcome, TriageOutcome::HumanReviewBacklog);
    assert!(engine.is_degraded(), "circuit breaker must trip on 2nd 503");

    // 2. While degraded, a periodic Medium C2 beaconing burst (non_benign_floor == true) ALSO pins to HumanReviewBacklog without hitting server!
    let calls_at_trip = state.calls.load(Ordering::SeqCst);
    let beacon_burst: Vec<EventEnvelope> = (0..4)
        .map(|i| {
            make_event_with_rule(
                "srv-beacon-03",
                [10, 50, 0, 14],
                [203, 0, 113, 12],
                8080,
                Severity::Medium,
                now + TimeDelta::seconds(10 * i),
                Some("suricata:c2_beacon"),
            )
        })
        .collect();
    let v_beacon = engine.classify(&snap, &beacon_burst).await.unwrap();
    assert_eq!(v_beacon.outcome, TriageOutcome::HumanReviewBacklog);
    assert_eq!(
        state.calls.load(Ordering::SeqCst),
        calls_at_trip,
        "open breaker must not call /v1/systemone"
    );

    // Verify all 3 pinned to SqliteStore HumanReviewBacklog AND PriorityEventBus P0
    let hr_incidents = sqlite
        .list_incidents(Some(IncidentStatus::HumanReviewBacklog), 20)
        .unwrap();
    assert_eq!(hr_incidents.len(), 3);
    for _ in 0..3 {
        let msg = bus.recv().await.unwrap().expect("P0 escalation on bus");
        assert_eq!(msg.priority, BusPriority::P0);
        assert!(matches!(msg.payload, BusPayload::Escalation(_)));
    }

    // 3. Distinct Medium non-floor burst spills cleanly to redb DurableOutbox (zero autonomous blocks!)
    let mut med_burst = Vec::new();
    for idx in 0..5_u8 {
        med_burst.push(make_event(
            &format!("med-host-{idx}"),
            [10, 60, 0, 10 + idx],
            [198, 51, 100, 20 + idx],
            9000 + u16::from(idx),
            Severity::Medium,
            now + TimeDelta::milliseconds(i64::from(idx)),
        ));
    }
    let v_med = engine.classify(&snap, &med_burst).await.unwrap();
    assert_eq!(v_med.outcome, TriageOutcome::HumanReviewBacklog);
    assert_ne!(v_med.outcome, TriageOutcome::ImmediateContainment);
    assert_eq!(state.calls.load(Ordering::SeqCst), calls_at_trip);

    // Outbox now contains pre_entry + 5 spilled Medium items = 6
    assert_eq!(outbox.active_count().unwrap(), 6);
    // Spilled Medium items did NOT clutter HumanReviewBacklog SQLite table
    assert_eq!(
        sqlite
            .list_incidents(Some(IncidentStatus::HumanReviewBacklog), 20)
            .unwrap()
            .len(),
        3
    );

    // 4. Partial recovery failure (2 succeed then 503): idempotent drain must ack only the 2 and requeue the remaining 3!
    state.status_code.store(200, Ordering::SeqCst);
    state.fail_after_n_ok.store(2, Ordering::SeqCst);
    let partial_report = engine.drain_backlog_on_recovery().await.unwrap();
    assert_eq!(partial_report.drained_count, 2);
    assert!(partial_report.still_degraded);
    assert!(engine.is_degraded());
    assert!(partial_report.requeued_count >= 1);
    assert_eq!(outbox.acked_count().unwrap(), 2);

    // 5. Simulate daemon restart by dropping and reopening DurableOutbox from disk, then draining remaining 3 idempotently!
    drop(engine);
    drop(outbox);
    let reopened_outbox = Arc::new(DurableOutbox::open(tmp.path().join("backlog.redb")).unwrap());
    let fresh_graph = Arc::new(SlidingEntityGraph::default());
    let restarted_engine = Stage1TriageEngine::new(client.clone(), fresh_graph)
        .with_sqlite(sqlite.clone())
        .with_outbox(reopened_outbox.clone())
        .with_bus(bus.clone())
        .with_security_profile(SecurityProfile::Flexible)
        .with_circuit_breaker(CircuitBreakerConfig {
            failure_threshold: 2,
            recovery_cooldown_secs: 60,
        });

    state.status_code.store(200, Ordering::SeqCst);
    state.fail_after_n_ok.store(0, Ordering::SeqCst);
    let full_report = restarted_engine.drain_backlog_on_recovery().await.unwrap();
    assert_eq!(full_report.drained_count, 3);
    assert!(!full_report.still_degraded);
    assert!(!restarted_engine.is_degraded());
    assert_eq!(reopened_outbox.acked_count().unwrap(), 5);

    // Pre-existing Stage2Escalation is STILL Pending in outbox, plus new EscalateStage2 verdicts from recovered Medium items
    let remaining = reopened_outbox.recover_unacked().unwrap();
    assert!(remaining.iter().any(|e| e.id == pre_entry.id));
    assert_eq!(
        sqlite
            .list_incidents(Some(IncidentStatus::Open), 20)
            .unwrap()
            .len(),
        5
    );

    // 6. Calling drain_backlog_on_recovery a second time is strictly idempotent (0 drained, 0 extra HTTP calls)
    let calls_after_drain = state.calls.load(Ordering::SeqCst);
    let noop_report = restarted_engine.drain_backlog_on_recovery().await.unwrap();
    assert_eq!(noop_report.drained_count, 0);
    assert_eq!(state.calls.load(Ordering::SeqCst), calls_after_drain);

    srv_handle.abort();
}

#[tokio::test]
async fn stg1_02_blackholed_endpoint_and_429_trip_breaker_fail_closed() {
    // Bind and immediately drop TcpListener -> guaranteed connection refused (blackholed transport)
    let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let tmp = TempDirGuard::new("stg1-02-blackhole");
    let sqlite = Arc::new(SqliteStore::open(tmp.path().join("bh.sqlite3")).unwrap());
    let outbox = Arc::new(DurableOutbox::open(tmp.path().join("bh.redb")).unwrap());

    let profile = System1EndpointProfile::kev_small(
        "dead-kev",
        System1TransportConfig::HttpUrl(format!("http://127.0.0.1:{}", dead_addr.port())),
        "kev-4b",
    )
    .with_calibrated(true);
    let client = Arc::new(System1Client::new(profile, None).unwrap());
    let graph = Arc::new(SlidingEntityGraph::default());
    let engine = Stage1TriageEngine::new(client, graph.clone())
        .with_sqlite(sqlite.clone())
        .with_outbox(outbox.clone())
        .with_security_profile(SecurityProfile::Flexible)
        .with_circuit_breaker(CircuitBreakerConfig {
            failure_threshold: 1,
            recovery_cooldown_secs: 60,
        });

    let now = Utc::now();
    let snap = graph.snapshot(None, 32).await.unwrap();
    let crit = make_event(
        "bh-host",
        [10, 70, 0, 1],
        [203, 0, 113, 99],
        443,
        Severity::Critical,
        now,
    );
    let v = engine.classify(&snap, &[crit]).await.unwrap();
    assert_eq!(v.outcome, TriageOutcome::HumanReviewBacklog);
    assert!(engine.is_degraded());
    assert_eq!(
        sqlite
            .list_incidents(Some(IncidentStatus::HumanReviewBacklog), 10)
            .unwrap()
            .len(),
        1
    );

    // 429 rate-limit response also trips breaker cleanly
    let state_429 = OutageServerState::new(429);
    let (addr_429, srv_429) = spawn_outage_server(state_429);
    let p_429 = System1EndpointProfile::kev_small(
        "ratelim-kev",
        System1TransportConfig::HttpUrl(format!("http://127.0.0.1:{}", addr_429.port())),
        "kev-4b",
    )
    .with_calibrated(true);
    let engine_429 = Stage1TriageEngine::new(
        Arc::new(System1Client::new(p_429, None).unwrap()),
        Arc::new(SlidingEntityGraph::default()),
    )
    .with_outbox(outbox.clone())
    .with_circuit_breaker(CircuitBreakerConfig {
        failure_threshold: 1,
        recovery_cooldown_secs: 60,
    });
    let med = make_event(
        "rl-host",
        [10, 70, 0, 2],
        [198, 51, 100, 88],
        80,
        Severity::Medium,
        now,
    );
    let v_429 = engine_429.classify(&snap, &[med]).await.unwrap();
    assert_eq!(v_429.outcome, TriageOutcome::HumanReviewBacklog);
    assert!(engine_429.is_degraded());
    assert_eq!(outbox.active_count().unwrap(), 1);

    srv_429.abort();
}

#[tokio::test]
async fn stg1_02_partial_recovery_failure_honors_threshold_cooldown_order_and_kill_switch() {
    let state = OutageServerState::new(503);
    let (addr, srv_handle) = spawn_outage_server(state.clone());

    let tmp = TempDirGuard::new("stg1-02-partial-rem");
    let sqlite = Arc::new(SqliteStore::open(tmp.path().join("rem.sqlite3")).unwrap());
    let outbox = Arc::new(DurableOutbox::open(tmp.path().join("rem.redb")).unwrap());

    let profile = System1EndpointProfile::kev_small(
        "rem-kev",
        System1TransportConfig::HttpUrl(format!("http://127.0.0.1:{}", addr.port())),
        "kev-4b",
    )
    .with_calibrated(true);
    let client = Arc::new(System1Client::new(profile, None).unwrap());
    let graph = Arc::new(SlidingEntityGraph::default());
    let engine = Stage1TriageEngine::new(client, graph.clone())
        .with_sqlite(sqlite.clone())
        .with_outbox(outbox.clone())
        .with_security_profile(SecurityProfile::Flexible)
        .with_circuit_breaker(CircuitBreakerConfig {
            failure_threshold: 3,
            recovery_cooldown_secs: 60,
        });

    let now = Utc::now();
    let snap = graph.snapshot(None, 32).await.unwrap();

    let pre_verdict = ikshaka_core::TriageVerdict {
        verdict_id: Uuid::now_v7(),
        event_ids: vec![Uuid::now_v7()],
        snapshot_id: None,
        outcome: TriageOutcome::EscalateStage2,
        confidence: 0.90,
        model_id: "kev-4b".to_owned(),
        calibrated: true,
        prompt_sha256: "c".repeat(64),
        rule_ids: vec!["pre-existing-stage2".to_owned()],
        rationale: "pending stage2 escalation".to_owned(),
        created_at: now,
    };
    let pre_entry = outbox.enqueue_escalation(pre_verdict).unwrap();

    // Trip breaker cleanly with failure_threshold = 3.
    for idx in 0..3_u8 {
        let ev = make_event(
            &format!("trip-host-{idx}"),
            [10, 80, 0, 1 + idx],
            [203, 0, 113, 1 + idx],
            443,
            Severity::Critical,
            now + TimeDelta::milliseconds(i64::from(idx)),
        );
        let v = engine.classify(&snap, &[ev]).await.unwrap();
        assert_eq!(v.outcome, TriageOutcome::HumanReviewBacklog);
    }
    assert!(engine.is_degraded());

    // Spill 4 Medium non-floor events directly into redb while degraded (enqueue pre-order check too).
    for idx in 0..4_u8 {
        let ev = make_event(
            &format!("spill-host-{idx}"),
            [10, 81, 0, 10 + idx],
            [198, 51, 100, 10 + idx],
            8443 + u16::from(idx),
            Severity::Medium,
            now + TimeDelta::seconds(1 + i64::from(idx)),
        );
        let msg = BusMessage::new(BusPriority::P1, BusPayload::Event(Box::new(ev)));
        outbox
            .enqueue(OutboxKind::ControlSignal, OutboxPayload::BusMessage(msg))
            .unwrap();
    }
    assert_eq!(outbox.active_count().unwrap(), 5);

    // Server recovers for 2 items (`immediate_containment`, conf=0.95) and returns 503 on item #3!
    *state.default_choice.lock().await = "immediate_containment".to_owned();
    state.status_code.store(200, Ordering::SeqCst);
    state.fail_after_n_ok.store(2, Ordering::SeqCst);

    let partial_report = engine.drain_backlog_on_recovery().await.unwrap();
    assert_eq!(partial_report.drained_count, 2);
    assert!(partial_report.still_degraded);
    assert!(
        engine.is_degraded(),
        "failure on recovered item #3 must trip breaker immediately even with failure_threshold=3"
    );

    // Recovered item #1 ran `record_success()` BEFORE `build_governed_verdict` -> saw `is_degraded() == false`!
    let item1_incident = sqlite
        .get_incident(partial_report.verdict_ids[0])
        .unwrap()
        .expect("persisted recovered item #1 incident");
    let item1_verdict = item1_incident.verdict.expect("item #1 verdict");
    assert_eq!(
        item1_verdict.outcome,
        TriageOutcome::ImmediateContainment,
        "item #1 must see is_degraded() == false during recovery verdict governance; got rationale: {}",
        item1_verdict.rationale
    );

    // Immediate probe must honor `recovery_cooldown_secs = 60` without touching `/v1/systemone`.
    let calls_after_partial = state.calls.load(Ordering::SeqCst);
    let immediate_probe = make_event(
        "cooldown-probe-host",
        [10, 82, 0, 1],
        [203, 0, 113, 55],
        443,
        Severity::High,
        now + TimeDelta::seconds(10),
    );
    let blocked_verdict = engine.classify(&snap, &[immediate_probe]).await.unwrap();
    assert_eq!(blocked_verdict.outcome, TriageOutcome::HumanReviewBacklog);
    assert_eq!(
        state.calls.load(Ordering::SeqCst),
        calls_after_partial,
        "recovery_cooldown_secs must block immediate breaker bypass"
    );

    // Pre-existing Stage2Escalation remained Pending throughout drain and is cleanly aborted by KillSwitch!
    let pre_state = outbox
        .get(pre_entry.id)
        .unwrap()
        .expect("pre_entry still in outbox");
    assert_eq!(pre_state.status, OutboxStatus::Pending);

    let halt = HaltSignal {
        signal_id: Uuid::now_v7(),
        triggered_at: Utc::now(),
        source: ikshaka_core::KillTriggerSource::CliCommand,
        operator_id: Some("operator-alice".to_owned()),
        reason: "emergency halt during partial recovery".to_owned(),
    };
    let abort_report = outbox.abort_pending_on_kill_switch(&halt).unwrap();
    assert!(abort_report.active_in_flight.is_empty());
    assert!(
        abort_report
            .aborted_pending
            .iter()
            .any(|e| e.id == pre_entry.id),
        "pre_entry Stage2Escalation must be aborted by abort_pending_on_kill_switch"
    );

    srv_handle.abort();
}
