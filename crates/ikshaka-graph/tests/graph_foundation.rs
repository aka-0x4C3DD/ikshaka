use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use chrono::{DateTime, TimeDelta, TimeZone, Utc};
use ikshaka_core::{
    CoreError, EntityGraphEngine, EntityKind, EntityRef, EventEnvelope, EventEnvelopeInput,
    NetworkTuple, ProcessContext, RedactionState, Severity, SourceKind,
};
use ikshaka_graph::{GraphWindowConfig, SlidingEntityGraph};

fn base_time() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 8, 1, 0, 0).unwrap()
}

fn net_event(
    ingest_ts: DateTime<Utc>,
    source_ts: DateTime<Utc>,
    host: Option<&str>,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    dst_port: u16,
    severity: Severity,
) -> EventEnvelope {
    let mut entities = Vec::new();
    let src = IpAddr::V4(Ipv4Addr::from(src_ip));
    let dst = IpAddr::V4(Ipv4Addr::from(dst_ip));
    entities.push(EntityRef {
        kind: EntityKind::Ip,
        id: src.to_string(),
        label: src.to_string(),
        attributes: BTreeMap::new(),
    });
    entities.push(EntityRef {
        kind: EntityKind::Ip,
        id: dst.to_string(),
        label: dst.to_string(),
        attributes: BTreeMap::new(),
    });
    if let Some(h) = host {
        entities.push(EntityRef {
            kind: EntityKind::Host,
            id: h.to_owned(),
            label: h.to_owned(),
            attributes: BTreeMap::new(),
        });
    }

    EventEnvelope::new(EventEnvelopeInput {
        ingest_ts,
        source_ts,
        source_kind: SourceKind::Zeek,
        source_instance: "zeek-test-01".to_owned(),
        host_id: host.map(str::to_owned),
        tenant_scope: "prod".to_owned(),
        severity,
        confidence: 0.9,
        entities,
        network_tuple: Some(NetworkTuple {
            src_ip: src,
            src_port: 50_000,
            dst_ip: dst,
            dst_port,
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
    .expect("valid event")
}

#[test]
fn graph_window_config_validates_bounds_and_thresholds() {
    let default_cfg = GraphWindowConfig::default();
    default_cfg.validate().expect("default config valid");

    assert!(matches!(
        GraphWindowConfig {
            window_secs: 0,
            ..default_cfg.clone()
        }
        .validate(),
        Err(CoreError::Validation { field, .. }) if field == "window_secs"
    ));
    assert!(matches!(
        GraphWindowConfig {
            max_nodes: 0,
            ..default_cfg.clone()
        }
        .validate(),
        Err(CoreError::Validation { field, .. }) if field == "max_nodes"
    ));
    assert!(matches!(
        GraphWindowConfig {
            beaconing_min_samples: 2,
            ..default_cfg.clone()
        }
        .validate(),
        Err(CoreError::Validation { field, .. }) if field == "beaconing_min_samples"
    ));
    assert!(matches!(
        GraphWindowConfig {
            beaconing_max_jitter_cv: f64::NAN,
            ..default_cfg
        }
        .validate(),
        Err(CoreError::Validation { field, .. }) if field == "beaconing_max_jitter_cv"
    ));
}

#[tokio::test]
async fn graph_rejects_tampered_envelope_and_implements_entity_graph_engine() {
    let graph = SlidingEntityGraph::default();
    let t0 = base_time();
    let mut ev = net_event(
        t0,
        t0,
        Some("ws-01"),
        [10, 0, 0, 10],
        [198, 51, 100, 44],
        443,
        Severity::Info,
    );
    ev.severity = Severity::Critical; // Tamper without recomputing integrity_sha256
    assert!(matches!(
        graph.ingest_event(&ev).await,
        Err(CoreError::IntegrityMismatch { .. })
    ));
    assert_eq!(graph.node_count(), 0);

    // Valid single outbound HTTPS connection should NOT trigger lateral movement floor
    let clean_ev = net_event(
        t0,
        t0,
        Some("ws-01"),
        [10, 0, 0, 10],
        [198, 51, 100, 44],
        443,
        Severity::Info,
    );
    graph
        .ingest_event(&clean_ev)
        .await
        .expect("ingest clean event");
    assert_eq!(graph.node_count(), 3);
    assert_eq!(graph.edge_count(), 2);

    let root = EntityRef {
        kind: EntityKind::Host,
        id: "ws-01".to_owned(),
        label: "ws-01".to_owned(),
        attributes: BTreeMap::new(),
    };
    let snap = graph.snapshot(Some(&root), 16).await.expect("snapshot");
    assert_eq!(snap.nodes.len(), 3);
    assert!(!snap.truncated);

    let report = graph
        .analyze_neighborhood(Some(&root), 16)
        .expect("analyze report");
    assert!(!report.non_benign_floor);
    assert!(report.vector.max_lateral_hops <= 1);
}

#[tokio::test]
async fn graph_enforces_sliding_window_and_low_degree_benign_eviction() {
    let cfg = GraphWindowConfig {
        window_secs: 60,
        max_nodes: 5,
        max_edges: 10,
        ..GraphWindowConfig::default()
    };
    let graph = SlidingEntityGraph::new(cfg).expect("valid config");
    let t0 = base_time();

    // High-severity cluster (2 nodes) should survive benign low-degree eviction
    let high_ev = net_event(
        t0,
        t0,
        None,
        [10, 1, 0, 1],
        [203, 0, 113, 9],
        4444,
        Severity::High,
    );
    graph.ingest_event(&high_ev).await.expect("ingest high");

    // Push several benign Info pairs beyond max_nodes = 5
    for i in 1..=5u8 {
        let benign = net_event(
            t0 + TimeDelta::seconds(i64::from(i)),
            t0 + TimeDelta::seconds(i64::from(i)),
            None,
            [10, 2, 0, i],
            [192, 0, 2, i],
            80,
            Severity::Info,
        );
        graph.ingest_event(&benign).await.expect("ingest benign");
    }
    assert!(graph.node_count() <= 5);
    assert!(graph.edge_count() <= 10);

    let high_root = EntityRef {
        kind: EntityKind::Ip,
        id: "10.1.0.1".to_owned(),
        label: "10.1.0.1".to_owned(),
        attributes: BTreeMap::new(),
    };
    let high_snap = graph
        .snapshot(Some(&high_root), 10)
        .await
        .expect("high node preserved");
    assert!(
        !high_snap.nodes.is_empty(),
        "high severity vertex should not be evicted before benign ones"
    );

    // Advance clock past window_secs=60; old nodes expire cleanly
    let future_ev = net_event(
        t0 + TimeDelta::seconds(120),
        t0 + TimeDelta::seconds(120),
        None,
        [10, 9, 0, 1],
        [192, 0, 2, 99],
        443,
        Severity::Info,
    );
    graph.ingest_event(&future_ev).await.expect("ingest future");
    let expired_snap = graph
        .snapshot(Some(&high_root), 10)
        .await
        .expect("expired query");
    assert!(expired_snap.nodes.is_empty());
    assert_eq!(graph.node_count(), 2);
}

#[tokio::test]
async fn graph_detects_fanout_lateral_hops_beaconing_and_process_lineage() {
    let cfg = GraphWindowConfig {
        fanout_spike_degree_threshold: 4,
        lateral_hop_threshold: 2,
        beaconing_min_samples: 4,
        beaconing_max_jitter_cv: 0.20,
        ..GraphWindowConfig::default()
    };
    let graph = SlidingEntityGraph::new(cfg).expect("valid config");
    let t0 = base_time();

    // 1. Periodic C2 beaconing (every 10s, jitter ~0) + fan-out
    for i in 0..4i64 {
        let ev = net_event(
            t0 + TimeDelta::seconds(i),
            t0 + TimeDelta::seconds(i * 10),
            Some("pivot-ws"),
            [10, 42, 0, 15],
            [203, 0, 113, 77],
            8443,
            Severity::Medium,
        );
        graph.ingest_event(&ev).await.expect("ingest beacon");
    }

    // Fan-out from pivot-ws / 10.42.0.15 to 4 distinct targets
    for dst_last in 20..24u8 {
        let ev = net_event(
            t0 + TimeDelta::seconds(5),
            t0 + TimeDelta::seconds(5),
            None,
            [10, 42, 0, 15],
            [10, 42, 1, dst_last],
            445,
            Severity::Medium,
        );
        graph.ingest_event(&ev).await.expect("ingest fanout");
    }

    // Lateral hop continuation: 10.42.1.20 -> 10.42.2.50 (now 10.42.0.15 -> 10.42.1.20 -> 10.42.2.50 = 2 hops)
    let hop2 = net_event(
        t0 + TimeDelta::seconds(6),
        t0 + TimeDelta::seconds(6),
        None,
        [10, 42, 1, 20],
        [10, 42, 2, 50],
        5985,
        Severity::Medium,
    );
    graph.ingest_event(&hop2).await.expect("ingest hop2");

    // Suspicious parent -> child process lineage on pivot-ws
    let parent_proc = EventEnvelope::new(EventEnvelopeInput {
        ingest_ts: t0 + TimeDelta::seconds(7),
        source_ts: t0 + TimeDelta::seconds(7),
        source_kind: SourceKind::Velociraptor,
        source_instance: "vel-01".to_owned(),
        host_id: Some("pivot-ws".to_owned()),
        tenant_scope: "prod".to_owned(),
        severity: Severity::Medium,
        confidence: 0.85,
        entities: Vec::new(),
        network_tuple: None,
        process_ctx: Some(ProcessContext {
            pid: 1010,
            ppid: Some(1),
            exe: "/usr/sbin/nginx".to_owned(),
            cmdline: None,
            uid: Some(33),
            sha256: None,
        }),
        mitre_tactics: vec!["execution".to_owned()],
        raw_ref: None,
        trace_id: None,
        span_id: None,
        redaction_state: RedactionState::RawLocal,
    })
    .unwrap();
    let child_proc = EventEnvelope::new(EventEnvelopeInput {
        ingest_ts: t0 + TimeDelta::seconds(8),
        source_ts: t0 + TimeDelta::seconds(8),
        source_kind: SourceKind::Velociraptor,
        source_instance: "vel-01".to_owned(),
        host_id: Some("pivot-ws".to_owned()),
        tenant_scope: "prod".to_owned(),
        severity: Severity::Medium,
        confidence: 0.9,
        entities: Vec::new(),
        network_tuple: None,
        process_ctx: Some(ProcessContext {
            pid: 2020,
            ppid: Some(1010),
            exe: "/bin/bash".to_owned(),
            cmdline: None,
            uid: Some(33),
            sha256: None,
        }),
        mitre_tactics: vec!["command-and-control".to_owned()],
        raw_ref: None,
        trace_id: None,
        span_id: None,
        redaction_state: RedactionState::RawLocal,
    })
    .unwrap();
    graph
        .ingest_event(&parent_proc)
        .await
        .expect("ingest parent");
    graph.ingest_event(&child_proc).await.expect("ingest child");

    let root = EntityRef {
        kind: EntityKind::Ip,
        id: "10.42.0.15".to_owned(),
        label: "10.42.0.15".to_owned(),
        attributes: BTreeMap::new(),
    };
    let report = graph
        .analyze_neighborhood(Some(&root), 64)
        .expect("analyze report");
    assert!(report.vector.beaconing_score >= 0.9, "periodic C2 detected");
    assert!(
        report
            .vector
            .beaconing_targets
            .contains(&"203.0.113.77".to_owned())
    );
    assert!(report.vector.fanout_score >= 0.8, "fanout spike detected");
    assert!(report.vector.max_lateral_hops >= 2, "2 lateral hops");
    assert!(report.vector.lateral_movement_score >= 0.75);
    assert!(
        report.vector.process_lineage_score >= 0.8,
        "nginx -> bash detected"
    );
    assert!(report.non_benign_floor);
    assert!(report.floor_reasons.len() >= 3);
    assert!(report.composite_score >= 0.75);
    assert!(report.stage2_priority_score >= 0.65);

    // Bounded truncation check when max_nodes < neighborhood size
    let truncated_report = graph
        .analyze_neighborhood(Some(&root), 3)
        .expect("bounded report");
    assert_eq!(truncated_report.snapshot.nodes.len(), 3);
    assert!(truncated_report.snapshot.truncated);
}
