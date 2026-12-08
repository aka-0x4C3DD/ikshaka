use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use chrono::{TimeDelta, Utc};
use ikshaka_core::{
    ActuatorKind, AgentTransport, AgentTransportMode, ApprovalGate, ApprovalRequest, ApprovalScope,
    ApprovalTicket, ArtifactId, ArtifactManifest, ArtifactVault, BlastRadiusTier, BusMessage,
    BusPayload, BusPriority, ChatboardHub, ChatboardPost, ContainmentActuator, ContainmentIntent,
    ContainmentOutcome, ContainmentReceipt, CoreError, DeepAgentSession, DeploymentTopology,
    DiagnosticArchiveFormat, DiagnosticBundleRequest, DiagnosticExporter, DiagnosticFileEntry,
    DiagnosticManifest, DiagnosticPreview, DiagnosticSummary, EntityGraphEngine,
    EntityGraphSnapshot, EntityKind, EntityRef, EventBus, EventEnvelope, EventEnvelopeInput,
    ExtensionKind, ExtensionManager, ExtensionManifest, ExtensionState, GITHUB_BUG_REPORT_BASE_URL,
    GraphEdge, HaltSignal, IocWatchlistProposal, KillSwitch, KillTriggerSource,
    MAX_DIAGNOSTIC_COMPRESSED_BYTES, MAX_DIAGNOSTIC_UNCOMPRESSED_BYTES, MAX_ISSUE_URL_BYTES,
    MediaAnalyzer, MediaKind, NetworkTuple, OpenUiComponentKind, OpenUiEffect, OpenUiIr,
    OpenUiNode, OpenUiPipeline, PostProvenance, ProcessContext, QualityFlag, RedactionCounts,
    RedactionState, SecurityProfile, Severity, SourceKind, System1Classifier, TelemetrySource,
    TriageOutcome, TriageVerdict, WatchlistAction, canonical_json_sha256,
    validate_human_operator_id,
};
use uuid::{Uuid, Version};

fn sample_envelope_input(
    ingest_ts: chrono::DateTime<Utc>,
    source_ts: chrono::DateTime<Utc>,
    confidence: f64,
) -> EventEnvelopeInput {
    let mut attrs = BTreeMap::new();
    attrs.insert("os".to_owned(), "linux".to_owned());

    EventEnvelopeInput {
        ingest_ts,
        source_ts,
        source_kind: SourceKind::Suricata,
        source_instance: "suricata-dmz-01".to_owned(),
        host_id: Some("host-42".to_owned()),
        tenant_scope: "prod-corp".to_owned(),
        severity: Severity::High,
        confidence,
        entities: vec![EntityRef {
            kind: EntityKind::Host,
            id: "host-42".to_owned(),
            label: "web-01".to_owned(),
            attributes: attrs,
        }],
        network_tuple: Some(NetworkTuple {
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            src_port: 51234,
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 80)),
            dst_port: 443,
            proto: "tcp".to_owned(),
            flow_id: Some("flow-99".to_owned()),
        }),
        process_ctx: Some(ProcessContext {
            pid: 4242,
            ppid: Some(1),
            exe: "/usr/bin/curl".to_owned(),
            cmdline: Some("curl https://example.invalid".to_owned()),
            uid: Some(1000),
            sha256: Some("a".repeat(64)),
        }),
        mitre_tactics: vec!["TA0011".to_owned()],
        raw_ref: Some(ArtifactId::from_bytes(b"raw-eve-json")),
        trace_id: Some("0123456789abcdef0123456789abcdef".to_owned()),
        span_id: Some("0123456789abcdef".to_owned()),
        redaction_state: RedactionState::RawLocal,
    }
}

#[test]
fn event_envelope_v1_validates_uuidv7_skew_confidence_and_integrity() {
    let now = Utc::now();

    // Exact 5s skew must not flag clock_skew_warn.
    let exact_5s = EventEnvelope::new(sample_envelope_input(
        now,
        now - TimeDelta::seconds(5),
        0.95,
    ))
    .expect("5s skew envelope must succeed");
    assert_eq!(exact_5s.schema_version, 1);
    assert_eq!(exact_5s.event_id.get_version(), Some(Version::SortRand));
    assert!(!exact_5s.quality_flags.contains(&QualityFlag::ClockSkewWarn));
    assert_eq!(exact_5s.integrity_sha256.len(), 64);
    exact_5s.verify_integrity().expect("integrity must verify");

    // >5s skew in either direction sets clock_skew_warn without dropping.
    let past_skew =
        EventEnvelope::new(sample_envelope_input(now, now - TimeDelta::seconds(6), 0.8))
            .expect("past skew >5s must still be accepted");
    assert!(
        past_skew
            .quality_flags
            .contains(&QualityFlag::ClockSkewWarn)
    );
    past_skew
        .verify_integrity()
        .expect("skewed envelope verifies");

    let future_skew = EventEnvelope::new(sample_envelope_input(
        now,
        now + TimeDelta::milliseconds(5001),
        0.5,
    ))
    .expect("future skew >5s must still be accepted");
    assert!(
        future_skew
            .quality_flags
            .contains(&QualityFlag::ClockSkewWarn)
    );
    future_skew
        .verify_integrity()
        .expect("future skewed verifies");

    // Tamper detection fails verify_integrity.
    let mut tampered = exact_5s.clone();
    tampered.severity = Severity::Info;
    let err = tampered
        .verify_integrity()
        .expect_err("tampering must fail");
    assert!(matches!(err, CoreError::IntegrityMismatch { .. }));

    // JSON roundtrip preserves integrity.
    let json = serde_json::to_string(&past_skew).expect("serialize");
    let decoded: EventEnvelope = serde_json::from_str(&json).expect("deserialize");
    decoded.verify_integrity().expect("roundtrip verifies");

    // Confidence validation: reject NaN, Inf, <0, >1.
    for invalid in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01, 1.01] {
        let err = EventEnvelope::new(sample_envelope_input(now, now, invalid))
            .expect_err("invalid confidence must fail");
        assert!(matches!(err, CoreError::Validation { .. }));
    }

    // Negative zero normalizes deterministically.
    let neg_zero =
        EventEnvelope::new(sample_envelope_input(now, now, -0.0)).expect("-0.0 normalizes");
    assert_eq!(neg_zero.confidence.to_bits(), 0.0_f64.to_bits());
    neg_zero.verify_integrity().expect("-0.0 envelope verifies");

    // Non-v1 schema_version and non-v7 UUID must fail verification.
    let mut bad_ver = exact_5s.clone();
    bad_ver.schema_version = 2;
    assert!(matches!(
        bad_ver.verify_integrity(),
        Err(CoreError::Validation { .. })
    ));

    let mut bad_uuid = exact_5s;
    bad_uuid.event_id = Uuid::nil();
    assert!(matches!(
        bad_uuid.verify_integrity(),
        Err(CoreError::Validation { .. })
    ));
}

#[test]
fn artifact_id_validates_sha256_prefix_and_64_hex_chars() {
    let computed = ArtifactId::from_bytes(b"hello");
    assert_eq!(
        computed.as_str(),
        "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
    assert_eq!(
        computed.hex_digest(),
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );

    let upper = format!("sha256:{}", "A".repeat(64));
    let parsed = ArtifactId::parse(&upper).expect("uppercase hex normalizes cleanly");
    assert_eq!(parsed.as_str(), format!("sha256:{}", "a".repeat(64)));

    for bad in [
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
        "sha256:short",
        &format!("sha256:{}z", "a".repeat(63)),
        &format!("sha256:../{}", "a".repeat(61)),
    ] {
        assert!(ArtifactId::parse(bad).is_err(), "expected error for {bad}");
        let quoted = serde_json::to_string(bad).unwrap();
        assert!(serde_json::from_str::<ArtifactId>(&quoted).is_err());
    }
}

#[test]
fn approval_ticket_enforces_exact_parameter_binding_expiry_and_revocation() {
    let now = Utc::now();
    let args = serde_json::json!({"ip": "203.0.113.42", "ttl_secs": 900});
    let request = ApprovalRequest::new(
        "containment.block_ip",
        args,
        "203.0.113.42",
        "session-01",
        BlastRadiusTier::LowReversible,
        "Remove nftables rule after 900s",
        SecurityProfile::Balanced,
        now,
        now + TimeDelta::minutes(5),
    )
    .expect("valid request");

    let ticket = ApprovalTicket::issue(
        &request,
        ApprovalScope::AllowOnce,
        now + TimeDelta::minutes(10),
        "operator-alice",
        now,
    )
    .expect("issue ticket");

    ticket
        .verify_binding(&request, now + TimeDelta::seconds(30))
        .expect("exact match before expiry must succeed");

    // Operation drift must fail closed.
    let mut drifted_op = request.clone();
    drifted_op.operation_kind = "containment.kill_process".to_owned();
    assert!(matches!(
        ticket.verify_binding(&drifted_op, now),
        Err(CoreError::TicketMismatch { .. })
    ));

    // Argument drift must fail closed (TicketMismatch checked before digest IntegrityMismatch).
    let mut drifted_args = request.clone();
    drifted_args.canonical_arguments_digest = "0".repeat(64);
    assert!(matches!(
        ticket.verify_binding(&drifted_args, now),
        Err(CoreError::TicketMismatch { .. })
    ));

    // Tampered canonical_arguments retaining the ticket's digest must fail IntegrityMismatch.
    let mut tampered_req_args = request.clone();
    tampered_req_args.canonical_arguments =
        serde_json::json!({"ip": "198.51.100.99", "ttl_secs": 900});
    assert!(matches!(
        ticket.verify_binding(&tampered_req_args, now),
        Err(CoreError::IntegrityMismatch { .. })
    ));
    assert!(matches!(
        ApprovalTicket::issue(
            &tampered_req_args,
            ApprovalScope::AllowOnce,
            now + TimeDelta::minutes(10),
            "operator-alice",
            now,
        ),
        Err(CoreError::IntegrityMismatch { .. })
    ));

    // Issuing against an already-expired request must fail closed with ApprovalExpired.
    assert!(matches!(
        ApprovalTicket::issue(
            &request,
            ApprovalScope::AllowOnce,
            now + TimeDelta::minutes(10),
            "operator-alice",
            now + TimeDelta::minutes(6),
        ),
        Err(CoreError::ApprovalExpired)
    ));

    // Target drift must fail closed.
    let mut drifted_target = request.clone();
    drifted_target.target = "10.0.0.1".to_owned();
    assert!(matches!(
        ticket.verify_binding(&drifted_target, now),
        Err(CoreError::TicketMismatch { .. })
    ));

    // Session drift must fail closed.
    let mut drifted_session = request.clone();
    drifted_session.session_id = "session-02".to_owned();
    assert!(matches!(
        ticket.verify_binding(&drifted_session, now),
        Err(CoreError::TicketMismatch { .. })
    ));

    // Expired request must fail closed even when ticket expiry_utc has not elapsed.
    assert!(matches!(
        ticket.verify_binding(&request, now + TimeDelta::minutes(6)),
        Err(CoreError::ApprovalExpired)
    ));

    // Expired ticket must fail closed.
    assert!(matches!(
        ticket.verify_binding(&request, now + TimeDelta::minutes(11)),
        Err(CoreError::ApprovalExpired)
    ));

    // Revoked ticket must fail verify_binding closed while preserving verify_integrity.
    let mut revoked = ticket.clone();
    revoked.revoked = true;
    revoked
        .verify_integrity()
        .expect("revoked flag stays excluded from binding digest");
    assert!(matches!(
        revoked.verify_binding(&request, now),
        Err(CoreError::ApprovalDenied { .. })
    ));

    // Standalone verify_integrity succeeds for intact tickets and fails on tampering.
    ticket.verify_integrity().expect("intact ticket verifies");

    // JSON roundtrip preserves binding integrity.
    let ticket_json = serde_json::to_string(&ticket).expect("serialize ticket");
    let decoded_ticket: ApprovalTicket =
        serde_json::from_str(&ticket_json).expect("deserialize ticket");
    decoded_ticket
        .verify_integrity()
        .expect("roundtrip ticket integrity verifies");
    decoded_ticket
        .verify_binding(&request, now + TimeDelta::seconds(30))
        .expect("roundtrip ticket binding verifies");

    // AllowScopedSession ticket remains valid across subsequent requests in the same session.
    let scoped_ticket = ApprovalTicket::issue(
        &request,
        ApprovalScope::AllowScopedSession { ttl_secs: 300 },
        now + TimeDelta::minutes(5),
        "operator-alice",
        now,
    )
    .expect("issue scoped ticket");
    let follow_up_req = ApprovalRequest::new(
        "containment.block_ip",
        serde_json::json!({"ip": "203.0.113.42", "ttl_secs": 900}),
        "203.0.113.42",
        "session-01",
        BlastRadiusTier::LowReversible,
        "Remove nftables rule after 900s",
        SecurityProfile::Flexible,
        now + TimeDelta::seconds(10),
        now + TimeDelta::minutes(5),
    )
    .expect("valid follow-up request");
    assert_ne!(scoped_ticket.request_id, follow_up_req.request_id);
    scoped_ticket
        .verify_binding(&follow_up_req, now + TimeDelta::seconds(15))
        .expect("scoped session ticket must verify across distinct request_id in same session");

    // Tampering ticket_id, request_id, scope, issued_at, binding_sha256, or operator_id must fail.
    let mut tampered_ticket_id = ticket.clone();
    tampered_ticket_id.ticket_id = Uuid::now_v7();
    let mut tampered_request_id = ticket.clone();
    tampered_request_id.request_id = Uuid::now_v7();
    let mut tampered_scope = ticket.clone();
    tampered_scope.scope = ApprovalScope::AllowScopedSession { ttl_secs: 900 };
    let mut tampered_issued_at = ticket.clone();
    tampered_issued_at.issued_at = now + TimeDelta::seconds(1);
    let mut tampered_digest = ticket.clone();
    tampered_digest.binding_sha256 = "f".repeat(64);
    let mut tampered_op = ticket;
    tampered_op.operator_id = "mallory".to_owned();

    for (field, tampered) in [
        ("ticket_id", tampered_ticket_id),
        ("request_id", tampered_request_id),
        ("scope", tampered_scope),
        ("issued_at", tampered_issued_at),
        ("binding_sha256", tampered_digest),
        ("operator_id", tampered_op),
    ] {
        assert!(
            matches!(
                tampered.verify_integrity(),
                Err(CoreError::IntegrityMismatch { .. })
            ),
            "tampered {field} must fail verify_integrity"
        );
        assert!(
            matches!(
                tampered.verify_binding(&request, now),
                Err(CoreError::IntegrityMismatch { .. })
            ),
            "tampered {field} must fail verify_binding"
        );
    }
}

#[test]
fn approval_ticket_binds_artifact_sha256_cryptographically_and_fails_closed_on_drift() {
    let now = Utc::now();
    let art_a = ArtifactId::from_bytes(b"artifact-alpha");
    let art_b = ArtifactId::from_bytes(b"artifact-beta");

    let mut req_a = ApprovalRequest::new(
        "egress.hybrid_image",
        serde_json::json!({"artifact_id": art_a.as_str()}),
        art_a.as_str(),
        "sess-art",
        BlastRadiusTier::HighImpact,
        "revoke image egress",
        SecurityProfile::Balanced,
        now,
        now + TimeDelta::minutes(5),
    )
    .expect("valid request");
    req_a.artifact_sha256 = Some(art_a.clone());

    let tick_a = ApprovalTicket::issue(
        &req_a,
        ApprovalScope::AllowOnce,
        now + TimeDelta::minutes(10),
        "operator-alice",
        now,
    )
    .expect("issue ticket");
    assert_eq!(tick_a.artifact_sha256.as_ref(), Some(&art_a));
    tick_a.verify_integrity().expect("integrity verifies");
    tick_a
        .verify_binding(&req_a, now + TimeDelta::seconds(5))
        .expect("binding verifies");

    // JSON roundtrip preserves artifact_sha256 binding
    let json = serde_json::to_string(&tick_a).expect("serialize");
    let decoded: ApprovalTicket = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(decoded.artifact_sha256.as_ref(), Some(&art_a));
    decoded.verify_integrity().expect("roundtrip integrity");
    decoded
        .verify_binding(&req_a, now + TimeDelta::seconds(5))
        .expect("roundtrip binding");

    // Request drift on artifact_sha256 (Some(art_b) or None) must fail TicketMismatch
    let mut req_b = req_a.clone();
    req_b.artifact_sha256 = Some(art_b.clone());
    assert!(matches!(
        tick_a.verify_binding(&req_b, now),
        Err(CoreError::TicketMismatch { .. })
    ));

    let mut req_none = req_a.clone();
    req_none.artifact_sha256 = None;
    assert!(matches!(
        tick_a.verify_binding(&req_none, now),
        Err(CoreError::TicketMismatch { .. })
    ));

    // Mutating ticket.artifact_sha256 (to Some(art_b) or None) fails verify_integrity & verify_binding
    let mut tampered_to_b = tick_a.clone();
    tampered_to_b.artifact_sha256 = Some(art_b);
    assert!(matches!(
        tampered_to_b.verify_integrity(),
        Err(CoreError::IntegrityMismatch { .. })
    ));
    assert!(matches!(
        tampered_to_b.verify_binding(&req_a, now),
        Err(CoreError::TicketMismatch { .. })
    ));
    assert!(matches!(
        tampered_to_b.verify_binding(&req_b, now),
        Err(CoreError::IntegrityMismatch { .. })
    ));

    let mut tampered_to_none = tick_a;
    tampered_to_none.artifact_sha256 = None;
    assert!(matches!(
        tampered_to_none.verify_integrity(),
        Err(CoreError::IntegrityMismatch { .. })
    ));
    assert!(matches!(
        tampered_to_none.verify_binding(&req_a, now),
        Err(CoreError::TicketMismatch { .. })
    ));

    // Ticket issued with None rejects request carrying Some(art_a)
    let tick_none = ApprovalTicket::issue(
        &req_none,
        ApprovalScope::AllowOnce,
        now + TimeDelta::minutes(10),
        "operator-alice",
        now,
    )
    .expect("issue none ticket");
    assert_eq!(tick_none.artifact_sha256, None);
    assert!(matches!(
        tick_none.verify_binding(&req_a, now),
        Err(CoreError::TicketMismatch { .. })
    ));
}

#[test]
fn validate_human_operator_id_and_watchlist_canonical_arguments_enforce_contracts() {
    for valid in ["operator-alice", "alice", "soc-analyst-1", "j.doe", "aiyan"] {
        validate_human_operator_id(valid)
            .unwrap_or_else(|e| panic!("valid human `{valid}` failed: {e}"));
    }

    for blank in [
        "",
        "   ",
        "\t\n",
        "alice\x1b[31m",
        "alice\nspoof",
        "alice\0",
        " alice",
        "alice ",
        "alice bob",
    ] {
        assert!(
            matches!(
                validate_human_operator_id(blank),
                Err(CoreError::Validation { ref field, .. }) if field == "operator_id"
            ),
            "blank/control/whitespace operator_id `{blank:?}` must fail with Validation"
        );
    }

    for non_human in [
        "system",
        "system\0",
        "hermes",
        "hermes-agent",
        "hermes local",
        "agent",
        "agent 1",
        "mcp",
        "stage1",
        "stage2",
        "stage1-agent",
        "stage2-agent",
        "policy:autonomous",
        "policy autonomous",
        "POLICY:autonomous",
        "Agent:helper",
        "HERMES:local",
        "Stage1:triage",
        "Stage2:investigate",
        "MCP:tool",
        "daemon",
        "ikshakad",
        "bot-1",
    ] {
        assert!(
            matches!(
                validate_human_operator_id(non_human),
                Err(CoreError::PolicyViolation { ref rule, .. })
                    if rule == "kill_switch.human_caller_required"
            ),
            "non-human `{non_human}` must fail with PolicyViolation"
        );
    }

    let suppression = IocWatchlistProposal {
        proposal_id: Uuid::now_v7(),
        proposed_by: PostProvenance::Stage2,
        action: WatchlistAction::SuppressOrWhitelist,
        indicator_kind: EntityKind::Ip,
        indicator_value: "198.51.100.99".to_owned(),
        ttl_secs: 300,
        reason: "Verified scanner".to_owned(),
        approval_ticket_id: None,
    };
    let expected = serde_json::json!({
        "action": "suppress_or_whitelist",
        "indicator_kind": "ip",
        "indicator_value": "198.51.100.99",
        "ttl_secs": 300,
    });
    assert_eq!(suppression.canonical_approval_arguments(), expected);

    let base_digest = canonical_json_sha256(&suppression.canonical_approval_arguments()).unwrap();
    let inflated_ttl = IocWatchlistProposal {
        ttl_secs: 31_536_000,
        ..suppression.clone()
    };
    assert_ne!(
        canonical_json_sha256(&inflated_ttl.canonical_approval_arguments()).unwrap(),
        base_digest
    );
    let drifted_kind = IocWatchlistProposal {
        indicator_kind: EntityKind::Domain,
        ..suppression
    };
    assert_ne!(
        canonical_json_sha256(&drifted_kind.canonical_approval_arguments()).unwrap(),
        base_digest
    );
}

#[test]
fn domain_schemas_defaults_and_invariants_hold() {
    assert_eq!(SecurityProfile::default(), SecurityProfile::Balanced);
    assert!(AgentTransportMode::LocalSandbox.enforces_host_os_sandbox());
    assert!(AgentTransportMode::HardenedContainer.enforces_host_os_sandbox());
    assert!(!AgentTransportMode::RemoteSshMtls.enforces_host_os_sandbox());

    let req = DiagnosticBundleRequest::default();
    assert!(!req.include_verbose_logs);
    assert_eq!(req.format, DiagnosticArchiveFormat::TarGz);
    let parsed_req: DiagnosticBundleRequest =
        serde_json::from_str(r#"{"format":"zip"}"#).expect("deserialize default toggle");
    assert!(!parsed_req.include_verbose_logs);
    assert_eq!(parsed_req.format, DiagnosticArchiveFormat::Zip);

    assert_eq!(MAX_DIAGNOSTIC_UNCOMPRESSED_BYTES, 2 * 1024 * 1024);
    assert_eq!(MAX_DIAGNOSTIC_COMPRESSED_BYTES, 512 * 1024);
    assert_eq!(MAX_ISSUE_URL_BYTES, 2_000);
    assert_eq!(
        GITHUB_BUG_REPORT_BASE_URL,
        "https://github.com/aka-0x4C3DD/ikshaka/issues/new"
    );

    let tightening = IocWatchlistProposal {
        proposal_id: Uuid::now_v7(),
        proposed_by: PostProvenance::Stage2,
        action: WatchlistAction::AddTightening,
        indicator_kind: EntityKind::Domain,
        indicator_value: "c2.example.invalid".to_owned(),
        ttl_secs: 3600,
        reason: "Observed periodic beacon".to_owned(),
        approval_ticket_id: None,
    };
    assert!(!tightening.requires_human_approval());

    let suppression = IocWatchlistProposal {
        action: WatchlistAction::SuppressOrWhitelist,
        ..tightening
    };
    assert!(suppression.requires_human_approval());
}

#[test]
fn all_domain_structs_and_15_port_trait_objects_compile() {
    let now = Utc::now();
    let artifact = ArtifactId::from_bytes(b"blob");
    let _topology = DeploymentTopology::OnPremAirGapped;

    let env = EventEnvelope::new(sample_envelope_input(now, now, 0.9)).unwrap();
    let _bus_msg = BusMessage::new(BusPriority::P0, BusPayload::Event(Box::new(env)));

    let _snapshot = EntityGraphSnapshot {
        snapshot_id: Uuid::now_v7(),
        captured_at: now,
        window_secs: 900,
        root_entity: None,
        nodes: vec![],
        edges: vec![GraphEdge {
            from_id: "a".to_owned(),
            to_id: "b".to_owned(),
            relation: "connects_to".to_owned(),
            weight: 1.0,
            event_count: 3,
        }],
        anomaly_score: 0.75,
        truncated: false,
    };

    let _verdict = TriageVerdict {
        verdict_id: Uuid::now_v7(),
        event_ids: vec![Uuid::now_v7()],
        snapshot_id: None,
        outcome: TriageOutcome::EscalateStage2,
        confidence: 0.88,
        model_id: "kev-4b".to_owned(),
        calibrated: true,
        prompt_sha256: "b".repeat(64),
        rule_ids: vec!["R-1".to_owned()],
        rationale: "Beacon cadence match".to_owned(),
        created_at: now,
    };

    let _halt = HaltSignal {
        signal_id: Uuid::now_v7(),
        triggered_at: now,
        source: KillTriggerSource::HotkeyCtrlShiftK,
        operator_id: Some("alice".to_owned()),
        reason: "Manual emergency stop".to_owned(),
    };

    let _ext = ExtensionManifest {
        id: "shodan-lookup".to_owned(),
        name: "Shodan Lookup".to_owned(),
        version: "1.0.0".to_owned(),
        kind: ExtensionKind::McpServer,
        source_url: Some("https://example.invalid/mcp.tar.zst".to_owned()),
        artifact_sha256: artifact.clone(),
        lockfile_sha256: Some("c".repeat(64)),
        declared_permissions: vec!["net:api.shodan.io".to_owned()],
        allowed_domains: vec!["api.shodan.io".to_owned()],
        state: ExtensionState::Quarantined,
        previous_version: None,
    };

    let _intent = ContainmentIntent {
        intent_id: Uuid::now_v7(),
        actuator_kind: ActuatorKind::HostFirewall,
        operation_kind: "containment.block_ip".to_owned(),
        target: "203.0.113.42".to_owned(),
        ttl_secs: Some(900),
        rollback_token: "rb-1".to_owned(),
        parameters: BTreeMap::new(),
        ticket_id: None,
    };

    let _receipt = ContainmentReceipt {
        intent_id: Uuid::now_v7(),
        actuator_kind: ActuatorKind::HostFirewall,
        target: "203.0.113.42".to_owned(),
        outcome: ContainmentOutcome::DryRunPassed,
        rollback_token: "rb-1".to_owned(),
        executed_at: now,
        detail: "dry-run ok".to_owned(),
    };

    let _post = ChatboardPost {
        post_id: Uuid::now_v7(),
        created_at: now,
        provenance: PostProvenance::Rss,
        source_label: "cisa-kev".to_owned(),
        title: "Advisory".to_owned(),
        body: "CVE-2026-0001".to_owned(),
        iocs: vec!["203.0.113.42".to_owned()],
        referenced_events: vec![],
    };

    let _ir = OpenUiIr {
        root: OpenUiNode {
            id: "root".to_owned(),
            component: OpenUiComponentKind::Stack,
            props: BTreeMap::new(),
            children: vec![],
        },
        effects: vec![OpenUiEffect::OpenUrl {
            url: "https://github.com/aka-0x4C3DD/ikshaka/issues/new".to_owned(),
        }],
        fallback_text: None,
    };

    let _artifact_manifest = ArtifactManifest {
        artifact_id: artifact,
        media_kind: MediaKind::Pcap,
        mime_type: "application/vnd.tcpdump.pcap".to_owned(),
        byte_len: 1024,
        created_at: now,
        metadata: BTreeMap::new(),
        keyframe_refs: vec![],
        bounded_preview: Some("PCAP header".to_owned()),
    };

    let diag_manifest = DiagnosticManifest {
        app_version: "0.1.0".to_owned(),
        os_arch: "linux-x86_64".to_owned(),
        deployment_profile: DeploymentTopology::OnPremAirGapped,
        security_profile: SecurityProfile::Strict,
        stage1_backend: "none".to_owned(),
        verbose_logs_included: false,
        redaction_counts: RedactionCounts::default(),
        truncated: false,
        total_bytes: 128,
        sha256_entries: vec![DiagnosticFileEntry {
            path: "manifest.json".to_owned(),
            size_bytes: 128,
            sha256: "d".repeat(64),
        }],
    };
    let _preview = DiagnosticPreview {
        manifest: diag_manifest,
        summary_json: "{}".to_owned(),
        scrubbed_logs_preview: None,
        estimated_compressed_bytes: 64,
        prefilled_issue_url: GITHUB_BUG_REPORT_BASE_URL.to_owned(),
        archive_bytes: vec![1, 2, 3],
    };
    let _summary = DiagnosticSummary {
        app_version: "0.1.0".to_owned(),
        os: "linux".to_owned(),
        arch: "x86_64".to_owned(),
        deployment_topology: DeploymentTopology::OnPremAirGapped,
        security_profile: SecurityProfile::Strict,
        stage1_backend: "none".to_owned(),
        active_connectors: vec![],
        degraded_components: vec![],
        generated_at: now,
    };

    #[allow(clippy::too_many_arguments)]
    fn assert_all_15_ports_dyn_safe(
        _: Option<&dyn TelemetrySource>,
        _: Option<&dyn EventBus>,
        _: Option<&dyn EntityGraphEngine>,
        _: Option<&dyn System1Classifier>,
        _: Option<&dyn AgentTransport>,
        _: Option<&dyn DeepAgentSession>,
        _: Option<&dyn ExtensionManager>,
        _: Option<&dyn ContainmentActuator>,
        _: Option<&dyn ChatboardHub>,
        _: Option<&dyn ApprovalGate>,
        _: Option<&dyn KillSwitch>,
        _: Option<&dyn OpenUiPipeline>,
        _: Option<&dyn MediaAnalyzer>,
        _: Option<&dyn ArtifactVault>,
        _: Option<&dyn DiagnosticExporter>,
    ) {
    }

    assert_all_15_ports_dyn_safe(
        None, None, None, None, None, None, None, None, None, None, None, None, None, None, None,
    );
}
