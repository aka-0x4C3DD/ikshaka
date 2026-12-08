use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use chrono::{DateTime, TimeDelta, TimeZone, Utc};
use ikshaka_core::{
    EntityGraphEngine, EntityKind, EntityRef, EventEnvelope, EventEnvelopeInput, NetworkTuple,
    ProcessContext, RedactionState, Severity, SourceKind,
};
use ikshaka_graph::{GraphWindowConfig, SlidingEntityGraph};
use ikshaka_ingest::{
    EntityExtractionInput, NormalizationInput, PcapPacket, normalize_event, read_pcap_file,
    verify_packet_checksums,
};

fn pcap_packet_to_envelope(pkt: &PcapPacket, ingest_ts: DateTime<Utc>) -> Option<EventEnvelope> {
    verify_packet_checksums(&pkt.data).expect("committed PCAP frame checksums valid");
    let eth_payload = pkt.data.get(14..)?;
    let ihl = usize::from(eth_payload.first()? & 0x0f) * 4;
    let proto_num = *eth_payload.get(9)?;
    let src_ip = IpAddr::V4(Ipv4Addr::new(
        *eth_payload.get(12)?,
        *eth_payload.get(13)?,
        *eth_payload.get(14)?,
        *eth_payload.get(15)?,
    ));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(
        *eth_payload.get(16)?,
        *eth_payload.get(17)?,
        *eth_payload.get(18)?,
        *eth_payload.get(19)?,
    ));
    let l4 = eth_payload.get(ihl..)?;
    let src_port = u16::from_be_bytes([*l4.first()?, *l4.get(1)?]);
    let dst_port = u16::from_be_bytes([*l4.get(2)?, *l4.get(3)?]);
    let (proto, pay_off) = match proto_num {
        6 => ("tcp", usize::from(l4.get(12)? >> 4) * 4),
        17 => ("udp", 8),
        _ => return None,
    };
    let payload = l4.get(pay_off..).unwrap_or_default();

    let mut extraction = EntityExtractionInput::default();
    if let Some(host_hdr) = extract_ascii_host_header(payload) {
        extraction.domains.push(host_hdr);
        extraction.rule_ids.push("ET-CNC-HTTP-BEACON".to_owned());
    } else if dst_port == 53 || src_port == 53 {
        extraction
            .domains
            .push("beacon.badactor.invalid".to_owned());
    }

    let source_ts = Utc
        .timestamp_opt(i64::from(pkt.ts_sec), pkt.ts_usec * 1_000)
        .single()
        .expect("valid pcap ts");
    let host_id = (src_ip == IpAddr::V4(Ipv4Addr::new(10, 42, 0, 15))).then(|| "ws-01".to_owned());
    let severity = if extraction.rule_ids.is_empty() {
        Severity::Medium
    } else {
        Severity::High
    };

    Some(
        normalize_event(NormalizationInput {
            ingest_ts,
            source_ts,
            source_kind: SourceKind::Suricata,
            source_instance: "pcap-ingest-replay".to_owned(),
            host_id,
            tenant_scope: "prod".to_owned(),
            severity,
            confidence: 0.92,
            network_tuple: Some(NetworkTuple {
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                proto: proto.to_owned(),
                flow_id: None,
            }),
            process_ctx: None,
            mitre_tactics: vec!["command-and-control".to_owned()],
            extraction,
            raw_ref: None,
            trace_id: None,
            span_id: None,
            redaction_state: RedactionState::RawLocal,
        })
        .expect("normalize valid pcap packet"),
    )
}

fn base_time() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 8, 2, 0, 0).unwrap()
}

fn make_entity(kind: EntityKind, id: &str) -> EntityRef {
    EntityRef {
        kind,
        id: id.to_owned(),
        label: id.to_owned(),
        attributes: BTreeMap::new(),
    }
}

fn tcp_flow(src_ip: IpAddr, src_port: u16, dst_ip: IpAddr, dst_port: u16) -> NetworkTuple {
    NetworkTuple {
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        proto: "tcp".to_owned(),
        flow_id: None,
    }
}

fn net_envelope(
    ingest_ts: DateTime<Utc>,
    source_ts: DateTime<Utc>,
    host_id: Option<&str>,
    tuple: NetworkTuple,
    severity: Severity,
    entities: Vec<EntityRef>,
    mitre_tactics: Vec<String>,
) -> EventEnvelope {
    EventEnvelope::new(EventEnvelopeInput {
        ingest_ts,
        source_ts,
        source_kind: SourceKind::Suricata,
        source_instance: "suricata-sensor-01".to_owned(),
        host_id: host_id.map(str::to_owned),
        tenant_scope: "prod".to_owned(),
        severity,
        confidence: 0.9,
        entities,
        network_tuple: Some(tuple),
        process_ctx: None,
        mitre_tactics,
        raw_ref: None,
        trace_id: None,
        span_id: None,
        redaction_state: RedactionState::RawLocal,
    })
    .expect("valid net envelope")
}

fn proc_envelope(
    ingest_ts: DateTime<Utc>,
    host_id: &str,
    process_ctx: ProcessContext,
    severity: Severity,
    entities: Vec<EntityRef>,
) -> EventEnvelope {
    EventEnvelope::new(EventEnvelopeInput {
        ingest_ts,
        source_ts: ingest_ts,
        source_kind: SourceKind::Velociraptor,
        source_instance: "vel-endpoint-01".to_owned(),
        host_id: Some(host_id.to_owned()),
        tenant_scope: "prod".to_owned(),
        severity,
        confidence: 0.92,
        entities,
        network_tuple: None,
        process_ctx: Some(process_ctx),
        mitre_tactics: Vec::new(),
        raw_ref: None,
        trace_id: None,
        span_id: None,
        redaction_state: RedactionState::RawLocal,
    })
    .expect("valid proc envelope")
}

fn proc_ctx(pid: u32, ppid: Option<u32>, exe: &str, sha256: Option<&str>) -> ProcessContext {
    ProcessContext {
        pid,
        ppid,
        exe: exe.to_owned(),
        cmdline: None,
        uid: Some(33),
        sha256: sha256.map(str::to_owned),
    }
}

fn extract_ascii_host_header(payload: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(payload);
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Host:") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

#[tokio::test]
async fn pcap_multi_stage_attack_scores_all_dimensions_floor_and_truncation() {
    let pcap_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../ikshaka-ingest/tests/fixtures/pcaps/c2_beacon_dns_http.pcap");
    let packets = read_pcap_file(&pcap_path).expect("read committed c2_beacon_dns_http.pcap");
    assert!(packets.len() >= 8, "expected DNS + TCP/HTTP frames in pcap");

    let cfg = GraphWindowConfig {
        window_secs: 900,
        max_nodes: 256,
        max_edges: 1_024,
        fanout_spike_degree_threshold: 6,
        lateral_hop_threshold: 2,
        beaconing_min_samples: 4,
        beaconing_max_jitter_cv: 0.25,
    };
    let graph = SlidingEntityGraph::new(cfg).expect("valid config");
    let t0 = base_time();

    // 1. Ingest real packets from c2_beacon_dns_http.pcap via ikshaka_ingest::normalize_event
    for (i, pkt) in packets.iter().enumerate() {
        let ev =
            pcap_packet_to_envelope(pkt, t0 + TimeDelta::milliseconds(i64::try_from(i).unwrap()))
                .expect("valid normalized PCAP packet");
        graph.ingest_event(&ev).await.expect("ingest pcap frame");
    }

    // Add 4 periodic 10s HTTP beacon check-ins matching the PCAP C2 flow + rule hit
    for step in 0..4i64 {
        let ev = net_envelope(
            t0 + TimeDelta::seconds(1 + step),
            t0 + TimeDelta::seconds(step * 10),
            Some("ws-01"),
            tcp_flow(
                IpAddr::V4(Ipv4Addr::new(10, 42, 0, 15)),
                49152,
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)),
                80,
            ),
            Severity::High,
            vec![
                make_entity(EntityKind::Domain, "c2.badactor.invalid"),
                make_entity(EntityKind::Rule, "ET-CNC-HTTP-BEACON"),
            ],
            vec!["command-and-control".to_owned()],
        );
        graph.ingest_event(&ev).await.expect("ingest beacon tick");
    }

    // 2. Port scan fan-out from ws-01 (10.42.0.15) across 8 ports on internal target
    for port in [21u16, 22, 23, 25, 135, 139, 445, 3389] {
        let ev = net_envelope(
            t0 + TimeDelta::seconds(5),
            t0 + TimeDelta::seconds(5),
            Some("ws-01"),
            tcp_flow(
                IpAddr::V4(Ipv4Addr::new(10, 42, 0, 15)),
                55000,
                IpAddr::V4(Ipv4Addr::new(10, 42, 1, 10)),
                port,
            ),
            Severity::Medium,
            Vec::new(),
            vec!["discovery".to_owned()],
        );
        graph.ingest_event(&ev).await.expect("ingest port scan");
    }

    // 3. 3-hop lateral movement: ws-01 (10.42.0.15) -> jump-01 (10.42.1.10) -> app-01 (10.42.2.20) -> dc-01 (10.42.3.30)
    let hop1 = net_envelope(
        t0 + TimeDelta::seconds(6),
        t0 + TimeDelta::seconds(6),
        Some("ws-01"),
        tcp_flow(
            IpAddr::V4(Ipv4Addr::new(10, 42, 0, 15)),
            55100,
            IpAddr::V4(Ipv4Addr::new(10, 42, 1, 10)),
            22,
        ),
        Severity::Medium,
        vec![make_entity(EntityKind::Host, "jump-01")],
        vec!["lateral-movement".to_owned()],
    );
    let hop2 = net_envelope(
        t0 + TimeDelta::seconds(7),
        t0 + TimeDelta::seconds(7),
        Some("jump-01"),
        tcp_flow(
            IpAddr::V4(Ipv4Addr::new(10, 42, 1, 10)),
            55101,
            IpAddr::V4(Ipv4Addr::new(10, 42, 2, 20)),
            5985,
        ),
        Severity::High,
        vec![make_entity(EntityKind::Host, "app-01")],
        vec!["lateral-movement".to_owned()],
    );
    let hop3 = net_envelope(
        t0 + TimeDelta::seconds(8),
        t0 + TimeDelta::seconds(8),
        Some("app-01"),
        tcp_flow(
            IpAddr::V4(Ipv4Addr::new(10, 42, 2, 20)),
            55102,
            IpAddr::V4(Ipv4Addr::new(10, 42, 3, 30)),
            445,
        ),
        Severity::Critical,
        vec![
            make_entity(EntityKind::Host, "dc-01"),
            make_entity(EntityKind::Rule, "SIGMA-DC-LATERAL-SMB"),
        ],
        vec!["lateral-movement".to_owned()],
    );
    for hop in [&hop1, &hop2, &hop3] {
        graph.ingest_event(hop).await.expect("ingest lateral hop");
    }

    // 4. Rare nginx -> /bin/sh process lineage with User (runs_as) and FileHash (executes_hash)
    let hash_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let parent = proc_envelope(
        t0 + TimeDelta::seconds(9),
        "ws-01",
        proc_ctx(1010, Some(1), "/usr/sbin/nginx", None),
        Severity::Medium,
        vec![make_entity(EntityKind::User, "www-data")],
    );
    let child = proc_envelope(
        t0 + TimeDelta::seconds(10),
        "ws-01",
        proc_ctx(2020, Some(1010), "/bin/sh", Some(hash_hex)),
        Severity::High,
        vec![
            make_entity(EntityKind::User, "www-data"),
            make_entity(EntityKind::Rule, "FALCO-NGINX-SPAWN-SHELL"),
        ],
    );
    graph.ingest_event(&parent).await.expect("ingest nginx");
    graph.ingest_event(&child).await.expect("ingest /bin/sh");

    let root = make_entity(EntityKind::Host, "ws-01");
    let report = graph
        .analyze_neighborhood(Some(&root), 64)
        .expect("full neighborhood analysis");

    // Verify all 7 EntityKind variants appear in the snapshot
    for kind in [
        EntityKind::Host,
        EntityKind::Ip,
        EntityKind::Domain,
        EntityKind::Process,
        EntityKind::User,
        EntityKind::FileHash,
        EntityKind::Rule,
    ] {
        assert!(
            report.snapshot.nodes.iter().any(|n| n.kind == kind),
            "expected EntityKind::{kind:?} vertex in snapshot"
        );
    }

    // Verify directed relations
    let has_rel = |r: &str| report.snapshot.edges.iter().any(|e| e.relation == r);
    assert!(has_rel("spawns"), "expected spawns relation");
    assert!(has_rel("executes_hash"), "expected executes_hash relation");
    assert!(has_rel("runs_as"), "expected runs_as relation");
    assert!(
        has_rel("triggered_rule"),
        "expected triggered_rule relation"
    );
    assert!(
        has_rel("resolves_or_connects") && has_rel("resolves_to"),
        "expected DNS/HTTP domain resolution relations"
    );

    // Assert all anomaly scores & ST1-T1 non_benign_floor
    assert!(
        report.vector.fanout_score >= 0.8,
        "fanout_score={}",
        report.vector.fanout_score
    );
    assert!(
        report.vector.max_lateral_hops >= 3,
        "hops={}",
        report.vector.max_lateral_hops
    );
    assert!(
        report.vector.lateral_movement_score >= 0.8,
        "lat={}",
        report.vector.lateral_movement_score
    );
    assert!(
        report.vector.beaconing_score >= 0.8,
        "beacon={}",
        report.vector.beaconing_score
    );
    assert!(
        report
            .vector
            .beaconing_targets
            .iter()
            .any(|t| t == "203.0.113.77" || t == "c2.badactor.invalid"),
        "expected C2 beacon target in {:?}",
        report.vector.beaconing_targets
    );
    assert!(
        report.vector.process_lineage_score >= 0.8,
        "lineage={}",
        report.vector.process_lineage_score
    );
    assert!(report.vector.severity_rule_score >= 0.8);
    assert!(report.non_benign_floor);
    assert!(report.stage2_priority_score >= 0.70);

    // Verify deterministic BFS snapshot capping & truncation
    let snap1 = graph.snapshot(Some(&root), 5).await.expect("capped snap1");
    let snap2 = graph.snapshot(Some(&root), 5).await.expect("capped snap2");
    assert_eq!(snap1.nodes.len(), 5);
    assert!(snap1.truncated);
    assert_eq!(
        snap1.nodes, snap2.nodes,
        "BFS selection must be deterministic"
    );
    assert_eq!(
        snap1.edges, snap2.edges,
        "snapshot edges must be deterministic"
    );
}

#[tokio::test]
async fn port_scan_single_target_multi_port_triggers_fanout_spike() {
    let cfg = GraphWindowConfig {
        fanout_spike_degree_threshold: 8,
        ..GraphWindowConfig::default()
    };
    let graph = SlidingEntityGraph::new(cfg).expect("cfg");
    let t0 = base_time();
    let scanner = IpAddr::V4(Ipv4Addr::new(10, 50, 0, 10));
    let target = IpAddr::V4(Ipv4Addr::new(10, 50, 0, 99));

    for port in 1000..1012u16 {
        let ev = net_envelope(
            t0 + TimeDelta::milliseconds(i64::from(port)),
            t0 + TimeDelta::milliseconds(i64::from(port)),
            None,
            tcp_flow(scanner, 51_000, target, port),
            Severity::Medium,
            Vec::new(),
            Vec::new(),
        );
        graph.ingest_event(&ev).await.expect("ingest port probe");
    }

    let root = make_entity(EntityKind::Ip, "10.50.0.10");
    let report = graph
        .analyze_neighborhood(Some(&root), 32)
        .expect("analyze");
    assert!(
        report.vector.fanout_score >= 0.8,
        "single-target 12-port scan must trigger fanout_score >= 0.8, got {}",
        report.vector.fanout_score
    );
    assert!(report.non_benign_floor);
}

#[tokio::test]
async fn lateral_movement_enforces_internal_rfc1918_and_ula_only_and_bounds_cliques() {
    let graph = SlidingEntityGraph::default();
    let t0 = base_time();

    // Public IP chain MUST NOT be treated as internal lateral movement
    let ext_chain = [
        ([10, 0, 0, 1], [198, 51, 100, 1]),
        ([198, 51, 100, 1], [203, 0, 113, 2]),
        ([203, 0, 113, 2], [192, 0, 2, 3]),
    ];
    for (i, (s, d)) in ext_chain.iter().enumerate() {
        let ev = net_envelope(
            t0 + TimeDelta::seconds(i as i64),
            t0 + TimeDelta::seconds(i as i64),
            None,
            tcp_flow(
                IpAddr::V4(Ipv4Addr::from(*s)),
                50000,
                IpAddr::V4(Ipv4Addr::from(*d)),
                443,
            ),
            Severity::Info,
            Vec::new(),
            Vec::new(),
        );
        graph.ingest_event(&ev).await.expect("ingest ext");
    }
    let ext_root = make_entity(EntityKind::Ip, "10.0.0.1");
    let ext_report = graph
        .analyze_neighborhood(Some(&ext_root), 32)
        .expect("ext");
    assert_eq!(
        ext_report.vector.max_lateral_hops, 0,
        "outbound public IPs must yield 0 internal lateral hops"
    );
    assert_eq!(ext_report.vector.lateral_movement_score, 0.0);
    assert!(!ext_report.non_benign_floor);

    // IPv6 ULA chain fd00:10::1 -> fd00:10::2 -> fd00:10::3 MUST yield >= 2 lateral hops
    let ula1 = IpAddr::V6("fd00:10::1".parse::<Ipv6Addr>().unwrap());
    let ula2 = IpAddr::V6("fd00:10::2".parse::<Ipv6Addr>().unwrap());
    let ula3 = IpAddr::V6("fd00:10::3".parse::<Ipv6Addr>().unwrap());
    for (i, (s, d)) in [(ula1, ula2), (ula2, ula3)].into_iter().enumerate() {
        let ev = net_envelope(
            t0 + TimeDelta::seconds(10 + i as i64),
            t0 + TimeDelta::seconds(10 + i as i64),
            None,
            tcp_flow(s, 51000, d, 5985),
            Severity::Medium,
            Vec::new(),
            Vec::new(),
        );
        graph.ingest_event(&ev).await.expect("ingest ula");
    }
    let ula_root = make_entity(EntityKind::Ip, "fd00:10::1");
    let ula_report = graph
        .analyze_neighborhood(Some(&ula_root), 32)
        .expect("ula");
    assert!(ula_report.vector.max_lateral_hops >= 2);
    assert!(ula_report.vector.lateral_movement_score >= 0.75);
    assert!(ula_report.non_benign_floor);

    // IPv4-mapped RFC1918 chain ::ffff:10.1.0.1 -> ::ffff:10.1.0.2 -> ::ffff:10.1.0.3
    let m1 = IpAddr::V6("::ffff:10.1.0.1".parse::<Ipv6Addr>().unwrap());
    let m2 = IpAddr::V6("::ffff:10.1.0.2".parse::<Ipv6Addr>().unwrap());
    let m3 = IpAddr::V6("::ffff:10.1.0.3".parse::<Ipv6Addr>().unwrap());
    for (i, (s, d)) in [(m1, m2), (m2, m3)].into_iter().enumerate() {
        let ev = net_envelope(
            t0 + TimeDelta::seconds(15 + i as i64),
            t0 + TimeDelta::seconds(15 + i as i64),
            None,
            tcp_flow(s, 51000, d, 445),
            Severity::Medium,
            Vec::new(),
            Vec::new(),
        );
        graph
            .ingest_event(&ev)
            .await
            .expect("ingest mapped rfc1918");
    }
    let m_rep = graph
        .analyze_neighborhood(Some(&make_entity(EntityKind::Ip, &m1.to_string())), 32)
        .expect("mapped");
    assert!(m_rep.vector.max_lateral_hops >= 2);

    // Dense 16-node RFC1918 clique must execute quickly without exponential DFS stall
    let clique_graph = SlidingEntityGraph::default();
    for src in 1..=16u8 {
        for dst in 1..=16u8 {
            if src != dst {
                let ev = net_envelope(
                    t0 + TimeDelta::seconds(1),
                    t0 + TimeDelta::seconds(1),
                    None,
                    tcp_flow(
                        IpAddr::V4(Ipv4Addr::new(172, 16, 0, src)),
                        40000,
                        IpAddr::V4(Ipv4Addr::new(172, 16, 0, dst)),
                        445,
                    ),
                    Severity::Medium,
                    Vec::new(),
                    Vec::new(),
                );
                clique_graph.ingest_event(&ev).await.expect("clique edge");
            }
        }
    }
    let clique_root = make_entity(EntityKind::Ip, "172.16.0.1");
    let clique_report = clique_graph
        .analyze_neighborhood(Some(&clique_root), 32)
        .expect("bounded clique analysis");
    assert!(clique_report.vector.max_lateral_hops >= 2);
}

#[tokio::test]
async fn beaconing_without_rule_does_not_trip_non_benign_floor_until_rule_hits() {
    let graph = SlidingEntityGraph::default();
    let t0 = base_time();

    // Periodic Info healthcheck polling every 10s with ZERO rules
    for i in 0..5i64 {
        let ev = net_envelope(
            t0 + TimeDelta::seconds(i),
            t0 + TimeDelta::seconds(i * 10),
            Some("health-ws"),
            tcp_flow(
                IpAddr::V4(Ipv4Addr::new(10, 20, 0, 5)),
                41000,
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
                443,
            ),
            Severity::Info,
            Vec::new(),
            Vec::new(),
        );
        graph.ingest_event(&ev).await.expect("ingest periodic info");
    }

    let root = make_entity(EntityKind::Ip, "10.20.0.5");
    let report_no_rule = graph
        .analyze_neighborhood(Some(&root), 16)
        .expect("no rule");
    assert!(report_no_rule.vector.beaconing_score >= 0.8);
    assert!(
        report_no_rule
            .vector
            .beaconing_targets
            .contains(&"198.51.100.20".to_owned())
    );
    assert!(
        !report_no_rule
            .vector
            .beaconing_targets
            .contains(&"10.20.0.5".to_owned()),
        "local runs_on IP must not appear in beaconing_targets"
    );
    assert!(
        !report_no_rule.non_benign_floor,
        "Info periodic traffic without rule hit must not trip non_benign_floor"
    );

    // Adding a matching Rule flips non_benign_floor to true (ST1-T1)
    let rule_ev = net_envelope(
        t0 + TimeDelta::seconds(6),
        t0 + TimeDelta::seconds(50),
        Some("health-ws"),
        tcp_flow(
            IpAddr::V4(Ipv4Addr::new(10, 20, 0, 5)),
            41000,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
            443,
        ),
        Severity::Medium,
        vec![make_entity(EntityKind::Rule, "SURICATA-C2-PERIODIC")],
        vec!["command-and-control".to_owned()],
    );
    graph.ingest_event(&rule_ev).await.expect("ingest rule hit");
    let report_with_rule = graph
        .analyze_neighborhood(Some(&root), 16)
        .expect("with rule");
    assert!(report_with_rule.non_benign_floor);
}

#[tokio::test]
async fn process_lineage_isolates_hosts_supports_out_of_order_and_ranks_rare_vs_common() {
    let graph = SlidingEntityGraph::default();
    let t0 = base_time();

    // Cross-host PID collision: nginx (pid 1010) on host-a, /bin/sh (pid 2020, ppid 1010) on host-b
    let host_a_nginx = proc_envelope(
        t0,
        "host-a",
        proc_ctx(1010, Some(1), "/usr/sbin/nginx", None),
        Severity::Info,
        Vec::new(),
    );
    let host_b_shell = proc_envelope(
        t0 + TimeDelta::seconds(1),
        "host-b",
        proc_ctx(2020, Some(1010), "/bin/sh", None),
        Severity::Info,
        Vec::new(),
    );
    graph.ingest_event(&host_a_nginx).await.expect("host-a");
    graph.ingest_event(&host_b_shell).await.expect("host-b");

    let host_b_root = make_entity(EntityKind::Host, "host-b");
    let isolated_report = graph
        .analyze_neighborhood(Some(&host_b_root), 16)
        .expect("isolated host-b");
    assert!(
        isolated_report.vector.process_lineage_score < 0.75,
        "cross-host PID collision must not pair nginx->/bin/sh, got {}",
        isolated_report.vector.process_lineage_score
    );

    // Out-of-order ingestion on host-c: child arrives BEFORE parent
    let host_c_child = proc_envelope(
        t0 + TimeDelta::seconds(2),
        "host-c",
        proc_ctx(3020, Some(3010), "/bin/sh", None),
        Severity::Medium,
        Vec::new(),
    );
    let host_c_parent = proc_envelope(
        t0 + TimeDelta::seconds(3),
        "host-c",
        proc_ctx(3010, Some(1), "/usr/sbin/nginx", None),
        Severity::Medium,
        Vec::new(),
    );
    graph
        .ingest_event(&host_c_child)
        .await
        .expect("child first");
    graph
        .ingest_event(&host_c_parent)
        .await
        .expect("parent second");

    let host_c_root = make_entity(EntityKind::Host, "host-c");
    let ooo_report = graph
        .analyze_neighborhood(Some(&host_c_root), 16)
        .expect("out-of-order lineage");
    assert!(
        ooo_report.vector.process_lineage_score >= 0.8,
        "out-of-order nginx->/bin/sh must still link and score >= 0.8, got {}",
        ooo_report.vector.process_lineage_score
    );

    // Rarity ranking: common benign systemd->cron (8x) < rare app->helper (1x)
    let rare_graph = SlidingEntityGraph::default();
    for i in 0..8u32 {
        let p = proc_envelope(
            t0 + TimeDelta::seconds(i64::from(i)),
            "host-common",
            proc_ctx(100 + i * 2, Some(1), "/usr/lib/systemd/systemd", None),
            Severity::Info,
            Vec::new(),
        );
        let c = proc_envelope(
            t0 + TimeDelta::seconds(i64::from(i)),
            "host-common",
            proc_ctx(101 + i * 2, Some(100 + i * 2), "/usr/sbin/cron", None),
            Severity::Info,
            Vec::new(),
        );
        rare_graph.ingest_event(&p).await.expect("systemd");
        rare_graph.ingest_event(&c).await.expect("cron");
    }
    let rare_p = proc_envelope(
        t0 + TimeDelta::seconds(20),
        "host-rare",
        proc_ctx(9000, Some(1), "/opt/custom/app", None),
        Severity::Info,
        Vec::new(),
    );
    let rare_c = proc_envelope(
        t0 + TimeDelta::seconds(21),
        "host-rare",
        proc_ctx(9001, Some(9000), "/tmp/dropper", None),
        Severity::Info,
        Vec::new(),
    );
    rare_graph.ingest_event(&rare_p).await.expect("rare p");
    rare_graph.ingest_event(&rare_c).await.expect("rare c");

    let common_rep = rare_graph
        .analyze_neighborhood(Some(&make_entity(EntityKind::Host, "host-common")), 32)
        .expect("common");
    let rare_rep = rare_graph
        .analyze_neighborhood(Some(&make_entity(EntityKind::Host, "host-rare")), 32)
        .expect("rare");
    assert!(
        rare_rep.vector.process_lineage_score > common_rep.vector.process_lineage_score,
        "rare spawn ({}) must score higher than repeated common spawn ({})",
        rare_rep.vector.process_lineage_score,
        common_rep.vector.process_lineage_score
    );
}

#[tokio::test]
async fn stage2_priority_reflects_severity_centrality_lateral_hops_and_window_age() {
    let cfg = GraphWindowConfig {
        window_secs: 600,
        ..GraphWindowConfig::default()
    };
    let graph = SlidingEntityGraph::new(cfg).expect("cfg");
    let t0 = base_time();

    // Cluster A arrives early at t0 (waits 500s once clock reaches t0 + 500s)
    let ev_a = net_envelope(
        t0,
        t0,
        Some("old-host"),
        tcp_flow(
            IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1)),
            40000,
            IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2)),
            445,
        ),
        Severity::High,
        Vec::new(),
        Vec::new(),
    );
    graph.ingest_event(&ev_a).await.expect("ingest old");

    // Cluster B has identical severity & structure but arrives fresh at t0 + 500s
    let ev_b = net_envelope(
        t0 + TimeDelta::seconds(500),
        t0 + TimeDelta::seconds(500),
        Some("new-host"),
        tcp_flow(
            IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)),
            40000,
            IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2)),
            445,
        ),
        Severity::High,
        Vec::new(),
        Vec::new(),
    );
    graph.ingest_event(&ev_b).await.expect("ingest new");

    let rep_old = graph
        .analyze_neighborhood(Some(&make_entity(EntityKind::Host, "old-host")), 16)
        .expect("old report");
    let rep_new = graph
        .analyze_neighborhood(Some(&make_entity(EntityKind::Host, "new-host")), 16)
        .expect("new report");

    assert!(
        rep_old.stage2_priority_score > rep_new.stage2_priority_score,
        "older waiting cluster ({}) must outrank identical fresh cluster ({})",
        rep_old.stage2_priority_score,
        rep_new.stage2_priority_score
    );

    // Higher centrality + lateral hops on Critical cluster outranks fresh High cluster
    let lat1 = net_envelope(
        t0 + TimeDelta::seconds(501),
        t0 + TimeDelta::seconds(501),
        Some("crit-hub"),
        tcp_flow(
            IpAddr::V4(Ipv4Addr::new(10, 3, 0, 1)),
            40000,
            IpAddr::V4(Ipv4Addr::new(10, 3, 0, 2)),
            445,
        ),
        Severity::Critical,
        Vec::new(),
        Vec::new(),
    );
    let lat2 = net_envelope(
        t0 + TimeDelta::seconds(502),
        t0 + TimeDelta::seconds(502),
        None,
        tcp_flow(
            IpAddr::V4(Ipv4Addr::new(10, 3, 0, 2)),
            40001,
            IpAddr::V4(Ipv4Addr::new(10, 3, 0, 3)),
            5985,
        ),
        Severity::Critical,
        Vec::new(),
        Vec::new(),
    );
    graph.ingest_event(&lat1).await.expect("lat1");
    graph.ingest_event(&lat2).await.expect("lat2");
    let rep_crit_lat = graph
        .analyze_neighborhood(Some(&make_entity(EntityKind::Host, "crit-hub")), 16)
        .expect("crit lat");
    assert!(rep_crit_lat.stage2_priority_score > rep_old.stage2_priority_score);
}

#[tokio::test]
async fn high_cardinality_flood_dos_25k_benign_preserves_all_critical_and_lateral_hubs() {
    let cfg = GraphWindowConfig {
        window_secs: 3600,
        max_nodes: 1_000,
        max_edges: 2_500,
        ..GraphWindowConfig::default()
    };
    let graph = SlidingEntityGraph::new(cfg).expect("cfg");
    let t0 = base_time();

    // Critical 2-hop lateral movement cluster + Rule vertex (6 vertices)
    let crit_hop1 = net_envelope(
        t0,
        t0,
        Some("crit-ws"),
        tcp_flow(
            IpAddr::V4(Ipv4Addr::new(10, 90, 0, 1)),
            50000,
            IpAddr::V4(Ipv4Addr::new(10, 90, 0, 2)),
            445,
        ),
        Severity::Critical,
        vec![make_entity(EntityKind::Rule, "CRIT-LATERAL-01")],
        vec!["lateral-movement".to_owned()],
    );
    let crit_hop2 = net_envelope(
        t0 + TimeDelta::seconds(1),
        t0 + TimeDelta::seconds(1),
        Some("crit-jump"),
        tcp_flow(
            IpAddr::V4(Ipv4Addr::new(10, 90, 0, 2)),
            50001,
            IpAddr::V4(Ipv4Addr::new(10, 90, 0, 3)),
            5985,
        ),
        Severity::Critical,
        vec![make_entity(EntityKind::Host, "crit-dc")],
        vec!["lateral-movement".to_owned()],
    );
    graph.ingest_event(&crit_hop1).await.expect("crit1");
    graph.ingest_event(&crit_hop2).await.expect("crit2");

    // Medium lateral-movement hub + Low Rule vertex (must ALSO survive benign Info flood!)
    let med_hop1 = net_envelope(
        t0,
        t0,
        Some("med-ws"),
        tcp_flow(
            IpAddr::V4(Ipv4Addr::new(10, 91, 0, 1)),
            50100,
            IpAddr::V4(Ipv4Addr::new(10, 91, 0, 2)),
            445,
        ),
        Severity::Medium,
        Vec::new(),
        Vec::new(),
    );
    let med_hop2 = net_envelope(
        t0 + TimeDelta::seconds(1),
        t0 + TimeDelta::seconds(1),
        Some("med-jump"),
        tcp_flow(
            IpAddr::V4(Ipv4Addr::new(10, 91, 0, 2)),
            50101,
            IpAddr::V4(Ipv4Addr::new(10, 91, 0, 3)),
            5985,
        ),
        Severity::Medium,
        vec![make_entity(EntityKind::Host, "med-dc")],
        Vec::new(),
    );
    let low_rule_ev = net_envelope(
        t0,
        t0,
        Some("rule-host"),
        tcp_flow(
            IpAddr::V4(Ipv4Addr::new(10, 92, 0, 1)),
            50200,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 200)),
            443,
        ),
        Severity::Low,
        vec![make_entity(EntityKind::Rule, "LOW-RULE-SURVIVOR")],
        Vec::new(),
    );
    graph.ingest_event(&med_hop1).await.expect("med1");
    graph.ingest_event(&med_hop2).await.expect("med2");
    graph.ingest_event(&low_rule_ev).await.expect("low rule");

    // Stream 25,000 unique synthetic benign Info IP events (50,000 unique IPs)
    for i in 0..25_000u32 {
        let a = ((i >> 8) & 0xff) as u8;
        let b = (i & 0xff) as u8;
        let ts = t0 + TimeDelta::milliseconds(2_000 + i64::from(i));
        let benign = net_envelope(
            ts,
            ts,
            None,
            tcp_flow(
                IpAddr::V4(Ipv4Addr::new(172, 16, a, b)),
                40_000 + (i % 1000) as u16,
                IpAddr::V4(Ipv4Addr::new(198, 51, a, b)),
                80,
            ),
            Severity::Info,
            Vec::new(),
            Vec::new(),
        );
        graph.ingest_event(&benign).await.expect("ingest flood");
        if i % 1000 == 0 {
            assert!(graph.node_count() <= 1_000);
            assert!(graph.edge_count() <= 2_500);
        }
    }

    assert!(graph.node_count() <= 1_000);
    assert!(graph.edge_count() <= 2_500);

    // 100% of Critical / Rule / lateral-movement vertices must survive intact
    let report = graph
        .analyze_neighborhood(Some(&make_entity(EntityKind::Host, "crit-ws")), 32)
        .expect("critical cluster intact");
    for (kind, id) in [
        (EntityKind::Host, "crit-ws"),
        (EntityKind::Host, "crit-jump"),
        (EntityKind::Host, "crit-dc"),
        (EntityKind::Ip, "10.90.0.1"),
        (EntityKind::Ip, "10.90.0.2"),
        (EntityKind::Ip, "10.90.0.3"),
        (EntityKind::Rule, "CRIT-LATERAL-01"),
    ] {
        assert!(
            report
                .snapshot
                .nodes
                .iter()
                .any(|n| n.kind == kind && n.id == id),
            "critical/lateral vertex ({kind:?}, {id}) evicted during flood"
        );
    }
    assert!(report.vector.max_lateral_hops >= 2);
    assert!(report.non_benign_floor);

    let med_report = graph
        .analyze_neighborhood(Some(&make_entity(EntityKind::Host, "med-ws")), 16)
        .expect("medium lateral hub intact");
    assert!(med_report.vector.max_lateral_hops >= 2);
    let rule_snap = graph
        .snapshot(Some(&make_entity(EntityKind::Rule, "LOW-RULE-SURVIVOR")), 8)
        .await
        .expect("low rule intact");
    assert!(!rule_snap.nodes.is_empty());

    // Edge boundary: tight max_nodes=4 packed with Critical nodes must NEVER exceed max_nodes
    // or evict Critical nodes when benign Info events arrive
    let tight_cfg = GraphWindowConfig {
        window_secs: 600,
        max_nodes: 4,
        max_edges: 4,
        ..GraphWindowConfig::default()
    };
    let tight = SlidingEntityGraph::new(tight_cfg).expect("tight cfg");
    for idx in 1..=2u8 {
        let ev = net_envelope(
            t0 + TimeDelta::seconds(i64::from(idx)),
            t0 + TimeDelta::seconds(i64::from(idx)),
            None,
            tcp_flow(
                IpAddr::V4(Ipv4Addr::new(10, 88, 0, idx)),
                1000,
                IpAddr::V4(Ipv4Addr::new(10, 88, 1, idx)),
                445,
            ),
            Severity::Critical,
            Vec::new(),
            Vec::new(),
        );
        tight.ingest_event(&ev).await.expect("tight crit");
    }
    assert_eq!(tight.node_count(), 4);

    let flood_info = net_envelope(
        t0 + TimeDelta::seconds(10),
        t0 + TimeDelta::seconds(10),
        None,
        tcp_flow(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            1234,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            80,
        ),
        Severity::Info,
        Vec::new(),
        Vec::new(),
    );
    tight.ingest_event(&flood_info).await.expect("tight info");
    assert!(
        tight.node_count() <= 4,
        "node_count exceeded max_nodes: {}",
        tight.node_count()
    );
    assert!(
        !tight
            .snapshot(Some(&make_entity(EntityKind::Ip, "10.88.0.1")), 8)
            .await
            .expect("snap")
            .nodes
            .is_empty(),
        "Critical node must never be evicted for incoming Info event"
    );
}

#[tokio::test]
async fn info_flood_preserves_unruled_medium_and_promoted_critical_runs_on_edges() {
    let t0 = base_time();

    // 1. Regression for Finding #6: 25,000 Info flood events must NEVER evict unruled Medium vertices/edges
    let med_cfg = GraphWindowConfig {
        window_secs: 3600,
        max_nodes: 32,
        max_edges: 32,
        ..GraphWindowConfig::default()
    };
    let med_graph = SlidingEntityGraph::new(med_cfg).expect("med cfg");
    let unruled_med = net_envelope(
        t0,
        t0,
        Some("med-unruled-host"),
        tcp_flow(
            IpAddr::V4(Ipv4Addr::new(10, 93, 0, 1)),
            42000,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 93)),
            443,
        ),
        Severity::Medium,
        Vec::new(),
        Vec::new(),
    );
    med_graph
        .ingest_event(&unruled_med)
        .await
        .expect("unruled med");
    assert_eq!(med_graph.node_count(), 3);
    assert_eq!(med_graph.edge_count(), 2);

    for i in 0..25_000u32 {
        let a = ((i >> 8) & 0xff) as u8;
        let b = (i & 0xff) as u8;
        let ts = t0 + TimeDelta::milliseconds(1_000 + i64::from(i));
        let info_ev = net_envelope(
            ts,
            ts,
            None,
            tcp_flow(
                IpAddr::V4(Ipv4Addr::new(172, 17, a, b)),
                40_000,
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, b.max(1))),
                80,
            ),
            Severity::Info,
            Vec::new(),
            Vec::new(),
        );
        med_graph.ingest_event(&info_ev).await.expect("info flood");
    }
    assert!(med_graph.node_count() <= 32);
    assert!(med_graph.edge_count() <= 32);
    let med_snap = med_graph
        .snapshot(Some(&make_entity(EntityKind::Host, "med-unruled-host")), 16)
        .await
        .expect("unruled medium preserved");
    assert_eq!(
        med_snap.nodes.len(),
        3,
        "all 3 unruled Medium vertices must survive 25k Info flood"
    );
    assert_eq!(
        med_snap.edges.len(),
        2,
        "both unruled Medium edges must survive 25k Info flood"
    );

    // Tight capacity check for Finding #6: max_nodes=4 holding 3 unruled Medium nodes must NOT
    // evict any Medium vertex or edge when an Info event needing 2 new nodes arrives.
    let tight_med = SlidingEntityGraph::new(GraphWindowConfig {
        window_secs: 3600,
        max_nodes: 4,
        max_edges: 3,
        ..GraphWindowConfig::default()
    })
    .expect("tight med cfg");
    tight_med
        .ingest_event(&unruled_med)
        .await
        .expect("tight med");
    let extra_info = net_envelope(
        t0 + TimeDelta::seconds(5),
        t0 + TimeDelta::seconds(5),
        None,
        tcp_flow(
            IpAddr::V4(Ipv4Addr::new(172, 17, 99, 1)),
            40_000,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)),
            80,
        ),
        Severity::Info,
        Vec::new(),
        Vec::new(),
    );
    tight_med
        .ingest_event(&extra_info)
        .await
        .expect("extra info");
    assert!(tight_med.node_count() <= 4);
    assert!(tight_med.edge_count() <= 3);
    let tight_snap = tight_med
        .snapshot(Some(&make_entity(EntityKind::Host, "med-unruled-host")), 8)
        .await
        .expect("tight med preserved");
    assert_eq!(
        tight_snap.nodes.len(),
        3,
        "all 3 unruled Medium nodes must survive tight Info eviction"
    );
    assert_eq!(
        tight_snap.edges.len(),
        2,
        "both unruled Medium edges must survive tight Info eviction"
    );

    // 2. Regression for Finding #9: Info runs_on edge attached to a later-promoted Critical host
    // must survive both Info floods and Medium edge pressure without being severed.
    let edge_cfg = GraphWindowConfig {
        window_secs: 3600,
        max_nodes: 32,
        max_edges: 8,
        ..GraphWindowConfig::default()
    };
    let edge_graph = SlidingEntityGraph::new(edge_cfg).expect("edge cfg");

    // Step A: initial Info network event creates Info `runs_on` edge: promoted-ws -> 10.94.0.1
    let initial_info = net_envelope(
        t0,
        t0,
        Some("promoted-ws"),
        tcp_flow(
            IpAddr::V4(Ipv4Addr::new(10, 94, 0, 1)),
            50000,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 94)),
            80,
        ),
        Severity::Info,
        Vec::new(),
        Vec::new(),
    );
    edge_graph
        .ingest_event(&initial_info)
        .await
        .expect("initial info");

    // Step B: separate Critical process event promotes `promoted-ws` to Critical without touching `runs_on`
    let promote_crit = proc_envelope(
        t0 + TimeDelta::seconds(1),
        "promoted-ws",
        proc_ctx(777, Some(1), "/tmp/implant", None),
        Severity::Critical,
        Vec::new(),
    );
    edge_graph
        .ingest_event(&promote_crit)
        .await
        .expect("promote crit");

    // Step C: flood with Info AND Medium events far beyond max_edges=8
    for i in 0..25_000u32 {
        let a = ((i >> 8) & 0xff) as u8;
        let b = (i & 0xff) as u8;
        let ts = t0 + TimeDelta::milliseconds(2_000 + i64::from(i));
        let sev = if i % 500 == 0 {
            Severity::Medium
        } else {
            Severity::Info
        };
        let ev = net_envelope(
            ts,
            ts,
            None,
            tcp_flow(
                IpAddr::V4(Ipv4Addr::new(172, 18, a, b)),
                30_000,
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, b.max(1))),
                443,
            ),
            sev,
            Vec::new(),
            Vec::new(),
        );
        edge_graph.ingest_event(&ev).await.expect("edge flood");
    }

    assert!(edge_graph.edge_count() <= 8);
    let crit_snap = edge_graph
        .snapshot(Some(&make_entity(EntityKind::Host, "promoted-ws")), 16)
        .await
        .expect("promoted host snap");
    assert!(
        crit_snap.edges.iter().any(|e| e.from_id == "promoted-ws"
            && e.to_id == "10.94.0.1"
            && e.relation == "runs_on"),
        "Info runs_on edge attached to promoted Critical host must not be severed; edges={:?}",
        crit_snap.edges
    );
    assert!(
        crit_snap
            .edges
            .iter()
            .any(|e| e.from_id == "promoted-ws" && e.relation == "spawns"),
        "spawns edge attached to promoted Critical host must remain intact"
    );
}

#[tokio::test]
async fn time_window_expiry_via_prune_expired_at() {
    let cfg = GraphWindowConfig {
        window_secs: 60,
        ..GraphWindowConfig::default()
    };
    let graph = SlidingEntityGraph::new(cfg).expect("cfg");
    let t0 = base_time();

    let ev_old = net_envelope(
        t0,
        t0,
        Some("old-box"),
        tcp_flow(
            IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1)),
            50000,
            IpAddr::V4(Ipv4Addr::new(10, 1, 1, 2)),
            443,
        ),
        Severity::Medium,
        Vec::new(),
        Vec::new(),
    );
    let ev_mid = net_envelope(
        t0 + TimeDelta::seconds(30),
        t0 + TimeDelta::seconds(30),
        Some("mid-box"),
        tcp_flow(
            IpAddr::V4(Ipv4Addr::new(10, 2, 2, 1)),
            50000,
            IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2)),
            443,
        ),
        Severity::High,
        Vec::new(),
        Vec::new(),
    );
    graph.ingest_event(&ev_old).await.expect("old");
    graph.ingest_event(&ev_mid).await.expect("mid");
    assert_eq!(graph.node_count(), 6);
    assert_eq!(graph.edge_count(), 4);

    // At t0 + 80s (cutoff = t0 + 20s): ev_old (t0) expires, ev_mid (t0 + 30s) survives
    let pruned = graph.prune_expired_at(t0 + TimeDelta::seconds(80));
    assert_eq!(pruned, 3);
    assert_eq!(graph.node_count(), 3);
    assert_eq!(graph.edge_count(), 2);
    assert!(
        graph
            .snapshot(Some(&make_entity(EntityKind::Host, "old-box")), 8)
            .await
            .unwrap()
            .nodes
            .is_empty()
    );
    assert_eq!(
        graph
            .snapshot(Some(&make_entity(EntityKind::Host, "mid-box")), 8)
            .await
            .unwrap()
            .nodes
            .len(),
        3
    );

    // At t0 + 200s (cutoff = t0 + 140s): everything expires cleanly
    let pruned2 = graph.prune_expired_at(t0 + TimeDelta::seconds(200));
    assert_eq!(pruned2, 3);
    assert_eq!(graph.node_count(), 0);
    assert_eq!(graph.edge_count(), 0);
}
