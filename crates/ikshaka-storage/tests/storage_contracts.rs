use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::time::Duration;

use chrono::{TimeDelta, Utc};
use ikshaka_core::{
    AgentTransportMode, ApprovalRequest, ApprovalScope, ApprovalTicket, ArtifactId, ArtifactVault,
    BlastRadiusTier, BusPriority, ChatboardPost, CoreError, DiagnosticArchiveFormat, EntityKind,
    EntityRef, EventEnvelope, EventEnvelopeInput, ExtensionKind, ExtensionManifest, ExtensionState,
    IocWatchlistProposal, NetworkTuple, PostProvenance, ProcessContext, RedactionState,
    SecurityProfile, Severity, SourceKind, TriageOutcome, TriageVerdict, WatchlistAction,
};
use ikshaka_storage::{
    AuditPayload, CredentialScope, CursorDedupStore, FsArtifactVault, HttpBatchSink,
    IncidentRecord, IncidentStatus, KeyringStore, NdjsonFileSink, SqliteStore, VaultConfig,
};
use rusqlite::Connection;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use uuid::Uuid;
use zeroize::Zeroizing;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::now_v7()));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(entries) = fs::read_dir(&self.0) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o700));
                        if let Ok(sub) = fs::read_dir(&p) {
                            for item in sub.flatten() {
                                let _ = fs::set_permissions(
                                    item.path(),
                                    fs::Permissions::from_mode(0o600),
                                );
                            }
                        }
                    } else {
                        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
                    }
                }
            }
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn deterministic_incompressible_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        out.push((state >> 24) as u8);
    }
    out
}

fn sample_envelope(severity: Severity) -> EventEnvelope {
    let now = Utc::now();
    let mut attrs = BTreeMap::new();
    attrs.insert("env".to_owned(), "lab".to_owned());

    EventEnvelope::new(EventEnvelopeInput {
        ingest_ts: now,
        source_ts: now,
        source_kind: SourceKind::Suricata,
        source_instance: "suricata-dmz-01".to_owned(),
        host_id: Some("host-42".to_owned()),
        tenant_scope: "prod-corp".to_owned(),
        severity,
        confidence: 0.91,
        entities: vec![EntityRef {
            kind: EntityKind::Host,
            id: "host-42".to_owned(),
            label: "web-01".to_owned(),
            attributes: attrs,
        }],
        network_tuple: Some(NetworkTuple {
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            src_port: 51234,
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88)),
            dst_port: 443,
            proto: "tcp".to_owned(),
            flow_id: Some("flow-77".to_owned()),
        }),
        process_ctx: Some(ProcessContext {
            pid: 4242,
            ppid: Some(1),
            exe: "/usr/bin/curl".to_owned(),
            cmdline: Some("curl https://example.invalid".to_owned()),
            uid: Some(1000),
            sha256: Some("b".repeat(64)),
        }),
        mitre_tactics: vec!["TA0011".to_owned()],
        raw_ref: Some(ArtifactId::from_bytes(b"raw-eve")),
        trace_id: Some("0123456789abcdef0123456789abcdef".to_owned()),
        span_id: Some("0123456789abcdef".to_owned()),
        redaction_state: RedactionState::PiiScrubbed,
    })
    .expect("valid sample event")
}

fn bound_ticket_for_proposal(
    operation_kind: &str,
    proposal: &IocWatchlistProposal,
    scope: ApprovalScope,
    operator_id: &str,
    now: DateTime<Utc>,
) -> ApprovalTicket {
    let req = ApprovalRequest::new(
        operation_kind,
        proposal.canonical_approval_arguments(),
        &proposal.indicator_value,
        "sess-storage-test",
        BlastRadiusTier::LowReversible,
        "remove watchlist suppression",
        SecurityProfile::Balanced,
        now,
        now + TimeDelta::minutes(10),
    )
    .expect("valid request");
    ApprovalTicket::issue(&req, scope, now + TimeDelta::minutes(10), operator_id, now)
        .expect("valid ticket")
}

fn bound_ticket_for_op(operation_kind: &str, target: &str, now: DateTime<Utc>) -> ApprovalTicket {
    let dummy = IocWatchlistProposal {
        proposal_id: Uuid::now_v7(),
        proposed_by: PostProvenance::Stage2,
        action: WatchlistAction::SuppressOrWhitelist,
        indicator_kind: EntityKind::Ip,
        indicator_value: target.to_owned(),
        ttl_secs: 300,
        reason: "test".to_owned(),
        approval_ticket_id: None,
    };
    bound_ticket_for_proposal(
        operation_kind,
        &dummy,
        ApprovalScope::AllowOnce,
        "operator-alice",
        now,
    )
}

fn bound_ticket_for(target: &str, now: DateTime<Utc>) -> ApprovalTicket {
    bound_ticket_for_op("watchlist_suppress", target, now)
}

use chrono::DateTime;

#[test]
fn sqlite_wal_incidents_and_asymmetric_watchlist_fail_closed() {
    let tmp = TempDirGuard::new("ikshaka-storage-sqlite-wl");
    let db_path = tmp.path().join("ops.sqlite3");
    let store = SqliteStore::open(&db_path).expect("open SqliteStore");

    assert_eq!(
        store.journal_mode().expect("journal_mode").to_lowercase(),
        "wal"
    );

    let now = Utc::now();
    let incident = IncidentRecord {
        incident_id: Uuid::now_v7(),
        created_at: now,
        updated_at: now,
        tenant_scope: "prod-corp".to_owned(),
        severity: Severity::High,
        status: IncidentStatus::Investigating,
        title: "Suspicious outbound C2 beacon".to_owned(),
        summary: "Repeated TLS handshake to 198.51.100.88".to_owned(),
        verdict: Some(TriageVerdict {
            verdict_id: Uuid::now_v7(),
            event_ids: vec![Uuid::now_v7()],
            snapshot_id: Some(Uuid::now_v7()),
            outcome: TriageOutcome::EscalateStage2,
            confidence: 0.88,
            model_id: "kev-9b".to_owned(),
            calibrated: true,
            prompt_sha256: "c".repeat(64),
            rule_ids: vec!["RULE-C2-01".to_owned()],
            rationale: "periodic egress".to_owned(),
            created_at: now,
        }),
        event_ids: vec![Uuid::now_v7()],
        rollback_token: Some("rb-123".to_owned()),
    };
    store.upsert_incident(&incident).expect("upsert incident");
    let loaded = store
        .get_incident(incident.incident_id)
        .expect("get incident")
        .expect("incident present");
    assert_eq!(loaded, incident);
    assert_eq!(
        store
            .list_incidents(Some(IncidentStatus::Investigating), 10)
            .expect("list incidents")
            .len(),
        1
    );

    // Tightening IoC proposal applies without human ticket.
    let tighten = IocWatchlistProposal {
        proposal_id: Uuid::now_v7(),
        proposed_by: PostProvenance::Stage2,
        action: WatchlistAction::AddTightening,
        indicator_kind: EntityKind::Ip,
        indicator_value: "198.51.100.88".to_owned(),
        ttl_secs: 600,
        reason: "Observed periodic beacon".to_owned(),
        approval_ticket_id: None,
    };
    let entry = store
        .apply_watchlist_proposal(&tighten, None, now)
        .expect("tightening applies without ticket");
    assert_eq!(entry.indicator_value, "198.51.100.88");

    // Unapproved suppression must fail closed.
    let unapproved_suppress = IocWatchlistProposal {
        proposal_id: Uuid::now_v7(),
        proposed_by: PostProvenance::Stage2,
        action: WatchlistAction::SuppressOrWhitelist,
        indicator_kind: EntityKind::Ip,
        indicator_value: "198.51.100.99".to_owned(),
        ttl_secs: 300,
        reason: "False positive claim".to_owned(),
        approval_ticket_id: None,
    };
    let err = store
        .apply_watchlist_proposal(&unapproved_suppress, None, now)
        .expect_err("unapproved suppression must fail closed");
    assert!(matches!(err, CoreError::ApprovalDenied { .. }));

    // Wrong-target or revoked ticket must fail closed.
    let wrong_ticket = bound_ticket_for("203.0.113.5", now);
    let suppress_with_wrong = IocWatchlistProposal {
        approval_ticket_id: Some(wrong_ticket.ticket_id),
        ..unapproved_suppress.clone()
    };
    let err = store
        .apply_watchlist_proposal(&suppress_with_wrong, Some(&wrong_ticket), now)
        .expect_err("mismatched target ticket must fail");
    assert!(matches!(err, CoreError::TicketMismatch { .. }));

    // Expired, revoked, and tampered tickets must fail closed.
    let mut revoked_ticket = bound_ticket_for("198.51.100.99", now);
    revoked_ticket.revoked = true;
    let suppress_revoked = IocWatchlistProposal {
        approval_ticket_id: Some(revoked_ticket.ticket_id),
        ..unapproved_suppress.clone()
    };
    assert!(matches!(
        store.apply_watchlist_proposal(&suppress_revoked, Some(&revoked_ticket), now),
        Err(CoreError::ApprovalDenied { .. })
    ));

    let expired_ticket = bound_ticket_for("198.51.100.99", now - TimeDelta::hours(1));
    let suppress_expired = IocWatchlistProposal {
        approval_ticket_id: Some(expired_ticket.ticket_id),
        ..unapproved_suppress.clone()
    };
    assert!(matches!(
        store.apply_watchlist_proposal(&suppress_expired, Some(&expired_ticket), now),
        Err(CoreError::ApprovalExpired)
    ));

    let mut tampered_ticket = bound_ticket_for("198.51.100.99", now);
    tampered_ticket.binding_sha256 = "0".repeat(64);
    let suppress_tampered = IocWatchlistProposal {
        approval_ticket_id: Some(tampered_ticket.ticket_id),
        ..unapproved_suppress.clone()
    };
    assert!(matches!(
        store.apply_watchlist_proposal(&suppress_tampered, Some(&tampered_ticket), now),
        Err(CoreError::IntegrityMismatch { .. })
    ));

    // Tickets issued for unrelated operations (e.g. containment.block_ip, vql.read) must fail closed.
    for bad_op in ["containment.block_ip", "vql.read"] {
        let wrong_op_ticket = bound_ticket_for_op(bad_op, "198.51.100.99", now);
        let suppress_wrong_op = IocWatchlistProposal {
            approval_ticket_id: Some(wrong_op_ticket.ticket_id),
            ..unapproved_suppress.clone()
        };
        assert!(
            matches!(
                store.apply_watchlist_proposal(&suppress_wrong_op, Some(&wrong_op_ticket), now),
                Err(CoreError::TicketMismatch { .. })
            ),
            "operation_kind `{bad_op}` must be rejected for watchlist suppression"
        );
    }

    // Bound valid ticket authorizes suppression, and AllowOnce replay must fail closed.
    let valid_ticket = bound_ticket_for_proposal(
        "watchlist.suppress",
        &unapproved_suppress,
        ApprovalScope::AllowOnce,
        "operator-alice",
        now,
    );
    let approved_suppress = IocWatchlistProposal {
        approval_ticket_id: Some(valid_ticket.ticket_id),
        ..unapproved_suppress.clone()
    };
    store
        .apply_watchlist_proposal(&approved_suppress, Some(&valid_ticket), now)
        .expect("approved suppression succeeds");

    let replay_suppress = IocWatchlistProposal {
        proposal_id: Uuid::now_v7(),
        ..approved_suppress.clone()
    };
    let replay_err = store
        .apply_watchlist_proposal(&replay_suppress, Some(&valid_ticket), now)
        .expect_err("replayed AllowOnce ticket must fail closed");
    assert!(matches!(replay_err, CoreError::ApprovalDenied { .. }));

    // Non-AllowOnce scope must fail closed on watchlist suppression.
    let scoped_ticket = bound_ticket_for_proposal(
        "watchlist.suppress",
        &unapproved_suppress,
        ApprovalScope::AllowScopedSession { ttl_secs: 300 },
        "operator-alice",
        now,
    );
    let suppress_scoped = IocWatchlistProposal {
        proposal_id: Uuid::now_v7(),
        approval_ticket_id: Some(scoped_ticket.ticket_id),
        ..unapproved_suppress.clone()
    };
    assert!(matches!(
        store.apply_watchlist_proposal(&suppress_scoped, Some(&scoped_ticket), now),
        Err(CoreError::ApprovalDenied { .. })
    ));

    // Non-human operator_id (e.g. "policy:autonomous") must fail closed.
    let auto_ticket = bound_ticket_for_proposal(
        "watchlist.suppress",
        &unapproved_suppress,
        ApprovalScope::AllowOnce,
        "policy:autonomous",
        now,
    );
    let suppress_auto = IocWatchlistProposal {
        proposal_id: Uuid::now_v7(),
        approval_ticket_id: Some(auto_ticket.ticket_id),
        ..unapproved_suppress.clone()
    };
    assert!(matches!(
        store.apply_watchlist_proposal(&suppress_auto, Some(&auto_ticket), now),
        Err(CoreError::PolicyViolation { .. })
    ));

    // Parameter drift in ttl_secs or indicator_kind must fail closed with TicketMismatch.
    let drift_ticket = bound_ticket_for_proposal(
        "watchlist.suppress",
        &unapproved_suppress,
        ApprovalScope::AllowOnce,
        "operator-alice",
        now,
    );
    let inflated_ttl = IocWatchlistProposal {
        proposal_id: Uuid::now_v7(),
        ttl_secs: 99_999,
        approval_ticket_id: Some(drift_ticket.ticket_id),
        ..unapproved_suppress.clone()
    };
    assert!(matches!(
        store.apply_watchlist_proposal(&inflated_ttl, Some(&drift_ticket), now),
        Err(CoreError::TicketMismatch { .. })
    ));

    let drifted_kind = IocWatchlistProposal {
        proposal_id: Uuid::now_v7(),
        indicator_kind: EntityKind::Domain,
        approval_ticket_id: Some(drift_ticket.ticket_id),
        ..unapproved_suppress
    };
    assert!(matches!(
        store.apply_watchlist_proposal(&drifted_kind, Some(&drift_ticket), now),
        Err(CoreError::TicketMismatch { .. })
    ));

    // TTL filtering: active now, expired after 601s.
    assert_eq!(store.active_watchlist(now).expect("active now").len(), 2);
    assert_eq!(
        store
            .active_watchlist(now + TimeDelta::seconds(350))
            .expect("active at +350s")
            .len(),
        1
    );
    assert_eq!(
        store
            .active_watchlist(now + TimeDelta::seconds(700))
            .expect("all expired at +700s")
            .len(),
        0
    );

    // AddTightening TTL cap and active cardinality cap fail closed.
    let capped_store = SqliteStore::open(tmp.path().join("capped.sqlite3"))
        .expect("open capped store")
        .with_watchlist_limits(600, 2)
        .expect("valid watchlist limits");
    let over_ttl = IocWatchlistProposal {
        proposal_id: Uuid::now_v7(),
        proposed_by: PostProvenance::Stage2,
        action: WatchlistAction::AddTightening,
        indicator_kind: EntityKind::Ip,
        indicator_value: "198.51.100.1".to_owned(),
        ttl_secs: 601,
        reason: "excessive ttl".to_owned(),
        approval_ticket_id: None,
    };
    assert!(
        capped_store
            .apply_watchlist_proposal(&over_ttl, None, now)
            .is_err()
    );

    for (idx, ip) in ["198.51.100.10", "198.51.100.11"].iter().enumerate() {
        let p = IocWatchlistProposal {
            proposal_id: Uuid::now_v7(),
            proposed_by: PostProvenance::Stage2,
            action: WatchlistAction::AddTightening,
            indicator_kind: EntityKind::Ip,
            indicator_value: (*ip).to_owned(),
            ttl_secs: 60,
            reason: format!("cap slot {idx}"),
            approval_ticket_id: None,
        };
        capped_store
            .apply_watchlist_proposal(&p, None, now)
            .expect("within cardinality cap");
    }
    let overflow = IocWatchlistProposal {
        proposal_id: Uuid::now_v7(),
        proposed_by: PostProvenance::Stage2,
        action: WatchlistAction::AddTightening,
        indicator_kind: EntityKind::Ip,
        indicator_value: "198.51.100.12".to_owned(),
        ttl_secs: 60,
        reason: "overflow".to_owned(),
        approval_ticket_id: None,
    };
    assert!(matches!(
        capped_store.apply_watchlist_proposal(&overflow, None, now),
        Err(CoreError::CapacityExceeded { .. })
    ));

    // Expired tightening entries no longer consume cardinality cap.
    let post_expiry = IocWatchlistProposal {
        proposal_id: Uuid::now_v7(),
        ..overflow
    };
    capped_store
        .apply_watchlist_proposal(&post_expiry, None, now + TimeDelta::seconds(61))
        .expect("expired tightening entries free capacity");
}

#[test]
fn sqlite_chatboard_append_and_fts5_ioc_search() {
    let tmp = TempDirGuard::new("ikshaka-storage-fts5");
    let store = SqliteStore::open(tmp.path().join("chat.sqlite3")).expect("open SqliteStore");
    let now = Utc::now();

    let post_rss = ChatboardPost {
        post_id: Uuid::now_v7(),
        created_at: now,
        provenance: PostProvenance::Rss,
        source_label: "cisa-kev".to_owned(),
        title: "Advisory CVE-2026-4242 active exploitation".to_owned(),
        body: "Observed callbacks to c2-beacon.example.net from edge appliances.".to_owned(),
        iocs: vec![
            "CVE-2026-4242".to_owned(),
            "c2-beacon.example.net".to_owned(),
        ],
        referenced_events: vec![],
    };
    let post_stage2 = ChatboardPost {
        post_id: Uuid::now_v7(),
        created_at: now + TimeDelta::seconds(1),
        provenance: PostProvenance::Stage2,
        source_label: "hermes-acp".to_owned(),
        title: "Stage 2 outbound correlation".to_owned(),
        body: "Process curl connected to 198.51.100.88 over TLS.".to_owned(),
        iocs: vec!["198.51.100.88".to_owned()],
        referenced_events: vec![Uuid::now_v7()],
    };

    assert_eq!(
        store.append_chatboard_post(&post_rss).expect("append rss"),
        post_rss.post_id
    );
    assert_eq!(
        store
            .append_chatboard_post(&post_stage2)
            .expect("append stage2"),
        post_stage2.post_id
    );

    // Append-only rejects duplicate post_id.
    let dup = store
        .append_chatboard_post(&post_rss)
        .expect_err("duplicate post_id must fail");
    assert!(matches!(dup, CoreError::Conflict { .. }));

    let cve_hits = store
        .search_chatboard_fts("CVE-2026-4242", 10)
        .expect("fts search CVE");
    assert_eq!(cve_hits, vec![post_rss.clone()]);

    let ip_hits = store
        .search_chatboard_fts("198.51.100.88", 10)
        .expect("fts search IP");
    assert_eq!(ip_hits, vec![post_stage2]);

    let domain_hits = store
        .search_chatboard_fts("c2-beacon.example.net", 10)
        .expect("fts search domain");
    assert_eq!(domain_hits, vec![post_rss]);

    // Punctuation-only or empty FTS5 queries must not fail with SQL syntax errors.
    assert!(
        store
            .search_chatboard_fts("---", 10)
            .expect("punctuation fts")
            .is_empty()
    );
    assert!(
        store
            .search_chatboard_fts("   ", 10)
            .expect("blank fts")
            .is_empty()
    );
}

#[test]
fn sqlite_audit_ledger_hash_chain_and_tamper_detection() {
    let tmp = TempDirGuard::new("ikshaka-storage-audit");
    let db_path = tmp.path().join("audit.sqlite3");
    let store = SqliteStore::open(&db_path).expect("open SqliteStore");
    let empty_status = store.verify_chain().expect("empty audit chain verifies");
    assert_eq!(empty_status.entry_count, 0);
    let now = Utc::now();

    let ticket = bound_ticket_for("host-42", now);
    let extension = ExtensionManifest {
        id: "ext-whois".to_owned(),
        name: "whois-mcp".to_owned(),
        version: "1.2.3".to_owned(),
        kind: ExtensionKind::McpServer,
        source_url: Some("https://example.invalid/whois.tgz".to_owned()),
        artifact_sha256: ArtifactId::from_bytes(b"ext-archive"),
        lockfile_sha256: Some("d".repeat(64)),
        declared_permissions: vec!["net:whois".to_owned()],
        allowed_domains: vec!["whois.iana.org".to_owned()],
        state: ExtensionState::InstalledPinned,
        previous_version: Some("1.2.2".to_owned()),
    };

    let payloads = [
        AuditPayload::ApprovalTicket(ticket),
        AuditPayload::ExtensionManifest(extension),
        AuditPayload::SecurityProfileChange {
            previous: SecurityProfile::Balanced,
            next: SecurityProfile::Strict,
            operator_id: "operator-alice".to_owned(),
            reason: "incident escalation".to_owned(),
        },
        AuditPayload::HybridEgressAttestation {
            request_sha256: "e".repeat(64),
            destination_host: "api.typesafe.ai".to_owned(),
            token_count: 1420,
            redaction_state: RedactionState::PiiScrubbed,
        },
        AuditPayload::DiagnosticBundleExport {
            archive_sha256: "f".repeat(64),
            format: DiagnosticArchiveFormat::TarGz,
            verbose_logs_included: false,
            total_bytes: 12_345,
            truncated: false,
        },
    ];

    let mut entries = Vec::new();
    for payload in &payloads {
        entries.push(store.append_audit_entry(payload).expect("append audit"));
    }
    assert_eq!(entries[0].seq_id, 1);
    assert_eq!(entries[0].prev_hash, "0".repeat(64));
    for idx in 1..entries.len() {
        assert_eq!(entries[idx].seq_id, (idx + 1) as u64);
        assert_eq!(entries[idx].prev_hash, entries[idx - 1].entry_hash);
    }

    let status = store.verify_chain().expect("chain verifies cleanly");
    assert_eq!(status.entry_count, 5);
    assert_eq!(status.head_seq_id, 5);
    assert_eq!(status.head_hash, entries[4].entry_hash);
    assert_eq!(store.list_audit_entries().expect("list audit").len(), 5);
    drop(store);

    // Tamper row 3 directly via SQLite and confirm verify_chain detects it.
    let conn = Connection::open(&db_path).expect("raw sqlite open");
    conn.execute(
        "UPDATE audit_ledger SET payload_json = replace(payload_json, 'incident escalation', 'tampered') WHERE seq_id = 3",
        [],
    )
    .expect("tamper row 3");
    drop(conn);

    let reopened = SqliteStore::open(&db_path).expect("reopen SqliteStore");
    let err = reopened
        .verify_chain()
        .expect_err("tampered payload must fail verify_chain");
    assert!(matches!(err, CoreError::IntegrityMismatch { .. }));

    // Also test deletion gap detection on a separate DB.
    let gap_db = tmp.path().join("audit_gap.sqlite3");
    let gap_store = SqliteStore::open(&gap_db).expect("open gap db");
    for payload in &payloads[..3] {
        gap_store.append_audit_entry(payload).expect("append");
    }
    drop(gap_store);

    let conn = Connection::open(&gap_db).expect("raw sqlite open");
    conn.execute("DELETE FROM audit_ledger WHERE seq_id = 2", [])
        .expect("delete middle row");
    drop(conn);

    let reopened_gap = SqliteStore::open(&gap_db).expect("reopen gap db");
    let err = reopened_gap
        .verify_chain()
        .expect_err("deleted middle row must fail verify_chain");
    assert!(matches!(err, CoreError::IntegrityMismatch { .. }));
}

#[test]
fn sqlite_audit_ledger_round_trips_stage2_gateway_call() {
    let tmp = TempDirGuard::new("ikshaka-storage-stage2-audit");
    let db_path = tmp.path().join("stage2_audit.sqlite3");
    let store = SqliteStore::open(&db_path).expect("open SqliteStore");

    let local_call = AuditPayload::Stage2GatewayCall {
        session_id: "sess-stage2-local-1".to_owned(),
        transport_mode: AgentTransportMode::LocalSandbox,
        host_os_sandboxed: AgentTransportMode::LocalSandbox.enforces_host_os_sandbox(),
        protocol: "mcp".to_owned(),
        method: "score_with_stage1".to_owned(),
        arguments_sha256: "a".repeat(64),
        decision: "allowed_autonomous".to_owned(),
        ticket_sha256: None,
    };
    let remote_call = AuditPayload::Stage2GatewayCall {
        session_id: "sess-stage2-remote-2".to_owned(),
        transport_mode: AgentTransportMode::RemoteSshMtls,
        host_os_sandboxed: AgentTransportMode::RemoteSshMtls.enforces_host_os_sandbox(),
        protocol: "acp".to_owned(),
        method: "containment.apply".to_owned(),
        arguments_sha256: "b".repeat(64),
        decision: "approved_ticket".to_owned(),
        ticket_sha256: Some("c".repeat(64)),
    };

    assert_eq!(local_call.kind_str(), "stage2_gateway_call");
    assert_eq!(remote_call.kind_str(), "stage2_gateway_call");

    let e1 = store
        .append_audit_entry(&local_call)
        .expect("append local Stage2GatewayCall");
    let e2 = store
        .append_audit_entry(&remote_call)
        .expect("append remote Stage2GatewayCall");
    assert_eq!(e1.seq_id, 1);
    assert_eq!(e2.seq_id, 2);
    assert_eq!(e2.prev_hash, e1.entry_hash);

    let status = store.verify_chain().expect("verify Stage2 audit chain");
    assert_eq!(status.entry_count, 2);
    assert_eq!(status.head_seq_id, 2);
    assert_eq!(status.head_hash, e2.entry_hash);

    drop(store);
    let reopened = SqliteStore::open(&db_path).expect("reopen SqliteStore");
    let entries = reopened.list_audit_entries().expect("list audit entries");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].payload, local_call);
    assert_eq!(entries[1].payload, remote_call);
    assert_eq!(reopened.verify_chain().expect("reverify chain"), status);
}

#[test]
fn redb_monotonic_cursors_and_bounded_dedup_survive_reopen() {
    let tmp = TempDirGuard::new("ikshaka-storage-redb");
    let db_path = tmp.path().join("cursor_dedup.redb");

    {
        let store = CursorDedupStore::open(&db_path, 3).expect("open redb store");
        assert_eq!(
            store
                .get_cursor("suricata:dmz-01")
                .expect("get empty cursor"),
            None
        );
        assert_eq!(
            store
                .advance_cursor("suricata:dmz-01", 10)
                .expect("advance cursor 10"),
            10
        );
        assert_eq!(
            store
                .advance_cursor("suricata:dmz-01", 42)
                .expect("advance cursor 42"),
            42
        );
        // Monotonicity rejects cursor regression.
        let err = store
            .advance_cursor("suricata:dmz-01", 41)
            .expect_err("cursor regression must fail");
        assert!(matches!(err, CoreError::Conflict { .. }));

        assert!(store.record_if_new("evt-1").expect("evt-1 new"));
        assert!(store.record_if_new("evt-2").expect("evt-2 new"));
        assert!(store.record_if_new("evt-3").expect("evt-3 new"));
        // Re-recording evt-1 refreshes recency and returns false.
        assert!(!store.record_if_new("evt-1").expect("evt-1 dup"));
        // Inserting evt-4 evicts oldest ("evt-2") keeping capacity 3.
        assert!(store.record_if_new("evt-4").expect("evt-4 new"));
        assert_eq!(store.dedup_len().expect("len"), 3);
    }

    let reopened = CursorDedupStore::open(&db_path, 3).expect("reopen redb store");
    assert_eq!(
        reopened
            .get_cursor("suricata:dmz-01")
            .expect("cursor persists"),
        Some(42)
    );
    assert_eq!(
        reopened.list_cursors().expect("list cursors"),
        vec![("suricata:dmz-01".to_owned(), 42)]
    );
    assert!(!reopened.contains_dedup("evt-2").expect("evt-2 evicted"));
    assert!(reopened.contains_dedup("evt-1").expect("evt-1 kept"));
    assert!(reopened.contains_dedup("evt-3").expect("evt-3 kept"));
    assert!(reopened.contains_dedup("evt-4").expect("evt-4 kept"));
    assert_eq!(
        reopened.dedup_snapshot().expect("snapshot"),
        vec!["evt-3".to_owned(), "evt-1".to_owned(), "evt-4".to_owned()]
    );
}

#[tokio::test]
async fn artifact_vault_write_once_perms_integrity_and_p2_quota_shedding() {
    let tmp = TempDirGuard::new("ikshaka-storage-vault");
    let vault_root = tmp.path().join("vault");

    let p0_blob = deterministic_incompressible_bytes(1, 350);
    let p1_blob = deterministic_incompressible_bytes(2, 350);
    let p2_oldest = deterministic_incompressible_bytes(3, 350);
    let p2_newer = deterministic_incompressible_bytes(4, 350);

    // Measure compressed size of one 350-byte incompressible blob (~360 bytes) and set quota to 1350
    // so 80% watermark = 1080 bytes: P0 + P1 + P2_oldest (~1080B) triggers shedding when P2_newer arrives.
    let probe_compressed = zstd::encode_all(&p0_blob[..], 3)
        .expect("zstd encode")
        .len() as u64;
    let max_bytes = probe_compressed * 3 + probe_compressed / 2;
    let vault =
        FsArtifactVault::open(VaultConfig::new(&vault_root, max_bytes)).expect("open vault");

    let p0_id = vault
        .store(&p0_blob, BusPriority::P0)
        .await
        .expect("store p0");
    let p1_id = vault
        .store(&p1_blob, BusPriority::P1)
        .await
        .expect("store p1");
    let p2_old_id = vault
        .store(&p2_oldest, BusPriority::P2)
        .await
        .expect("store p2 old");

    assert!(vault.exists(&p0_id).await.expect("exists p0"));
    assert_eq!(vault.load(&p0_id).await.expect("load p0"), p0_blob);
    assert_eq!(vault.load(&p1_id).await.expect("load p1"), p1_blob);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(&vault_root)
            .expect("vault dir meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        let blob_mode = fs::metadata(vault.blob_path(&p0_id))
            .expect("blob meta")
            .permissions()
            .mode()
            & 0o777;
        assert!(blob_mode == 0o400 || blob_mode == 0o600);
        assert_eq!(blob_mode & 0o111, 0, "blob must be non-executable");
    }

    // Storing p2_newer crosses 80% watermark and sheds p2_oldest while preserving P0/P1.
    let p2_new_id = vault
        .store(&p2_newer, BusPriority::P2)
        .await
        .expect("store p2 newer");
    let stats = vault.stats().expect("vault stats");
    assert!(stats.shed_p2_count >= 1);
    assert!(!vault.exists(&p2_old_id).await.expect("oldest p2 shed"));
    assert!(vault.exists(&p0_id).await.expect("p0 preserved"));
    assert!(vault.exists(&p1_id).await.expect("p1 preserved"));
    assert!(vault.exists(&p2_new_id).await.expect("p2 newer kept"));

    // Empty payload roundtrip + P2->P0 promotion prevents subsequent shedding.
    let empty_id = vault
        .store(b"", BusPriority::P2)
        .await
        .expect("store empty");
    assert_eq!(vault.load(&empty_id).await.expect("load empty"), b"");
    let promoted_id = vault
        .store(&p2_newer, BusPriority::P0)
        .await
        .expect("promote p2_newer to p0");
    assert_eq!(promoted_id, p2_new_id);
    assert_eq!(vault.load(&p0_id).await.expect("load p0"), p0_blob);
    assert_eq!(vault.load(&p1_id).await.expect("load p1"), p1_blob);

    // Corrupt P0 blob on disk to verify bit-rot/tampering detection.
    let p0_path = vault.blob_path(&p0_id);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&p0_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }
    let mut raw = fs::read(&p0_path).expect("read compressed blob");
    let last = raw.len() - 1;
    raw[last] ^= 0xff;
    fs::write(&p0_path, &raw).expect("write tampered blob");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&p0_path, fs::Permissions::from_mode(0o400)).expect("chmod 0400");
    }

    let err = vault
        .load(&p0_id)
        .await
        .expect_err("tampered blob must fail integrity");
    assert!(matches!(err, CoreError::IntegrityMismatch { .. }));
}

#[test]
fn keyring_roundtrip_zeroizing_and_r3_zero_github_token_guard() {
    let ns = format!("ikshaka.test.{}", Uuid::now_v7());
    let kr = KeyringStore::with_namespace(&ns).expect("valid namespace");

    struct Cleanup<'a>(&'a KeyringStore, Vec<(CredentialScope, &'a str)>);
    impl Drop for Cleanup<'_> {
        fn drop(&mut self) {
            for (scope, key) in &self.1 {
                let _ = self.0.delete_secret(scope, key);
            }
        }
    }

    let scopes = [
        (CredentialScope::SystemOne, "kev-api-key"),
        (CredentialScope::VelociraptorPin, "client-cert-pin"),
        (CredentialScope::QuicAcp, "session-psk"),
        (CredentialScope::RssFeed, "misp-feed-auth"),
    ];
    let _cleanup = Cleanup(&kr, scopes.to_vec());

    for (idx, (scope, key)) in scopes.iter().enumerate() {
        let secret = Zeroizing::new(format!("ikshaka-secret-value-{idx}-xyz"));
        kr.store_secret(scope, key, &secret)
            .expect("store credential in OS keyring");
        let loaded = kr.get_secret(scope, key).expect("read credential back");
        assert_eq!(loaded.as_str(), secret.as_str());
        kr.delete_secret(scope, key).expect("delete credential");
        let after_del = kr.get_secret(scope, key).expect_err("deleted entry absent");
        assert!(matches!(after_del, CoreError::NotFound { .. }));
    }

    // R3 zero-GitHub-token invariant: reject forbidden identifiers & token prefixes at runtime.
    let benign_secret = Zeroizing::new("valid-local-token".to_owned());
    for (bad_scope, bad_key) in [
        (CredentialScope::Custom("github".to_owned()), "pat"),
        (CredentialScope::SystemOne, "gh_token"),
        (CredentialScope::QuicAcp, "ghp_secret"),
        (
            CredentialScope::Custom("api.github.com".to_owned()),
            "bearer",
        ),
    ] {
        assert!(matches!(
            kr.store_secret(&bad_scope, bad_key, &benign_secret),
            Err(CoreError::PolicyViolation { .. })
        ));
        assert!(matches!(
            kr.get_secret(&bad_scope, bad_key),
            Err(CoreError::PolicyViolation { .. })
        ));
        assert!(matches!(
            kr.delete_secret(&bad_scope, bad_key),
            Err(CoreError::PolicyViolation { .. })
        ));
    }

    let gh_pat = Zeroizing::new("ghp_1234567890abcdef".to_owned());
    assert!(matches!(
        kr.store_secret(&CredentialScope::SystemOne, "valid-key", &gh_pat),
        Err(CoreError::PolicyViolation { .. })
    ));
}

#[tokio::test]
async fn analytical_sink_ndjson_file_and_loopback_http_batch_exporter() {
    let tmp = TempDirGuard::new("ikshaka-storage-sink");
    let ndjson_path = tmp.path().join("events.ndjson");
    let events = vec![
        sample_envelope(Severity::Medium),
        sample_envelope(Severity::Critical),
    ];

    let file_sink = NdjsonFileSink::new(&ndjson_path);
    let receipt = file_sink
        .export_batch(&events)
        .await
        .expect("export to NDJSON file");
    assert_eq!(receipt.records_exported, 2);
    assert!(receipt.bytes_written > 0);

    let file_text = fs::read_to_string(&ndjson_path).expect("read ndjson");
    let parsed: Vec<EventEnvelope> = file_text
        .lines()
        .map(|line| serde_json::from_str(line).expect("parse ndjson line"))
        .collect();
    assert_eq!(parsed, events);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&ndjson_path)
            .expect("ndjson meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Tampered EventEnvelope must be rejected before writing/sending.
    let mut tampered_event = events[0].clone();
    tampered_event.severity = Severity::Info;
    assert!(matches!(
        file_sink.export_batch(&[tampered_event]).await,
        Err(CoreError::IntegrityMismatch { .. })
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let target = tmp.path().join("real_target.txt");
        fs::write(&target, b"stay untouched").expect("write target");
        let link_ndjson = tmp.path().join("link.ndjson");
        symlink(&target, &link_ndjson).expect("create symlink");
        let link_sink = NdjsonFileSink::new(&link_ndjson);
        assert!(matches!(
            link_sink.export_batch(&events).await,
            Err(CoreError::PolicyViolation { .. })
        ));
        assert_eq!(fs::read(&target).expect("read target"), b"stay untouched");
    }

    // Loopback HTTP/1.1 sink server test.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener addr");

    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept client");
        let mut reader = BufReader::new(stream);
        let mut request_line = String::new();
        reader
            .read_line(&mut request_line)
            .await
            .expect("read request line");

        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read header");
            if line == "\r\n" || line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':')
                && k.eq_ignore_ascii_case("content-length")
            {
                content_len = v.trim().parse().expect("valid content-length");
            }
        }
        let mut body = vec![0u8; content_len];
        reader.read_exact(&mut body).await.expect("read body");

        let mut stream = reader.into_inner();
        stream
            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .expect("write response");
        stream.flush().await.expect("flush response");
        (request_line, body)
    });

    let http_sink = HttpBatchSink::new(addr, "127.0.0.1", "/v1/analytical/events")
        .expect("valid sink")
        .with_timeout(Duration::from_secs(5));
    let http_receipt = http_sink
        .export_batch(&events)
        .await
        .expect("export to loopback HTTP");
    assert_eq!(http_receipt.records_exported, 2);

    let (req_line, raw_body) = server_task.await.expect("server join");
    assert!(req_line.starts_with("POST /v1/analytical/events HTTP/1.1"));
    let http_parsed: Vec<EventEnvelope> = String::from_utf8(raw_body)
        .expect("utf8 body")
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse http ndjson line"))
        .collect();
    assert_eq!(http_parsed, events);

    // Non-2xx response must fail with CoreError::Transport.
    let err_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind err listener");
    let err_addr = err_listener.local_addr().expect("err addr");
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = err_listener.accept().await {
            let mut sink_buf = [0u8; 4096];
            let _ = stream.read(&mut sink_buf).await;
            let _ = stream
                .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });
    let fail_sink = HttpBatchSink::new(err_addr, "127.0.0.1", "/v1/analytical/events")
        .expect("valid fail sink");
    let err = fail_sink
        .export_batch(&events)
        .await
        .expect_err("503 must error");
    assert!(matches!(err, CoreError::Transport(_)));
}

#[cfg(feature = "analytics-duckdb")]
#[test]
fn optional_duckdb_analytics_sink_persists_and_queries_arrow_batches() {
    use ikshaka_storage::DuckDbAnalyticsSink;

    let tmp = TempDirGuard::new("ikshaka-storage-duckdb");
    let sink = DuckDbAnalyticsSink::open(tmp.path().join("analytics.duckdb"))
        .expect("open duckdb analytics sink");

    let e1 = sample_envelope(Severity::High);
    let e2 = sample_envelope(Severity::High);
    let e3 = sample_envelope(Severity::Medium);

    assert_eq!(
        sink.ingest_batch(&[e1.clone(), e2, e3])
            .expect("ingest batch"),
        3
    );
    // Re-ingesting identical event_id is idempotent.
    assert_eq!(sink.ingest_batch(&[e1]).expect("idempotent re-ingest"), 0);

    let batches = sink
        .query_severity_counts_arrow()
        .expect("query arrow batches");
    let total_rows: usize = batches.iter().map(|b| b.num_rows()).sum();
    assert_eq!(total_rows, 2);

    // Tampered EventEnvelope must fail closed before DuckDB ingestion.
    let mut tampered = sample_envelope(Severity::Critical);
    tampered.severity = Severity::Low;
    assert!(matches!(
        sink.ingest_batch(&[tampered]),
        Err(CoreError::IntegrityMismatch { .. })
    ));
}

#[cfg(feature = "vector-lancedb")]
#[tokio::test]
async fn optional_lancedb_vector_store_persists_and_searches_nearest() {
    use ikshaka_storage::LanceVectorStore;

    let tmp = TempDirGuard::new("ikshaka-storage-lancedb");
    let store = LanceVectorStore::connect(tmp.path().join("vectors.lance"), 4)
        .await
        .expect("connect lancedb");

    let inserted = store
        .upsert_embeddings(
            "event_embeddings",
            &[
                (
                    "evt-beacon".to_owned(),
                    "prod-corp".to_owned(),
                    vec![1.0, 0.0, 0.0, 0.0],
                ),
                (
                    "evt-benign".to_owned(),
                    "prod-corp".to_owned(),
                    vec![0.0, 1.0, 0.0, 0.0],
                ),
            ],
        )
        .await
        .expect("upsert embeddings");
    assert_eq!(inserted, 2);

    // Reject mismatched embedding dimensions.
    assert!(matches!(
        store
            .upsert_embeddings(
                "event_embeddings",
                &[("bad".to_owned(), "prod".to_owned(), vec![1.0, 2.0])],
            )
            .await,
        Err(CoreError::Validation { .. })
    ));

    let hits = store
        .search_nearest("event_embeddings", &[0.98, 0.02, 0.0, 0.0], 1)
        .await
        .expect("vector search");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].event_id, "evt-beacon");
    assert_eq!(hits[0].tenant_scope, "prod-corp");
    assert!(hits[0].distance < 0.05);
}
