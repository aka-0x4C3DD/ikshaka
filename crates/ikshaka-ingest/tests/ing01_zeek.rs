use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::{TimeDelta, TimeZone, Utc};
use futures_util::{SinkExt, StreamExt};
use ikshaka_bus::{BusConfig, PriorityEventBus};
use ikshaka_core::{
    ArtifactVault, BusPayload, BusPriority, CoreError, EntityKind, EventBus, QualityFlag, Severity,
    SourceKind, TelemetrySource,
};
use ikshaka_ingest::IngestError;
#[cfg(unix)]
use ikshaka_ingest::pcap_util::{read_pcap_file, verify_packet_checksums};
use ikshaka_ingest::rate_limit::RateLimitConfig;
use ikshaka_ingest::tls::{
    LoopbackMtlsPki, build_mtls_server_config, build_tls_acceptor, ensure_ring_crypto_provider,
    load_certs_from_pem, load_private_key_from_pem,
};
use ikshaka_ingest::zeek::{
    ZeekConfig, ZeekLogKind, ZeekSource, ZeekTransport, ZeekWsClientIdentity, parse_zeek_json_line,
};
use ikshaka_storage::{CursorDedupStore, FsArtifactVault, VaultConfig};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use uuid::Uuid;
use zeromq::{PubSocket, Socket, SocketEvent, SocketSend, ZmqMessage};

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

#[cfg(unix)]
struct ShortSocketDirGuard {
    path: PathBuf,
}

#[cfg(unix)]
impl ShortSocketDirGuard {
    fn new(prefix: &str) -> Self {
        let hex8 = &Uuid::now_v7().simple().to_string()[..8];
        let candidate = PathBuf::from(format!("/tmp/{prefix}-{hex8}"));
        let path = match fs::create_dir_all(&candidate) {
            Ok(()) => candidate,
            Err(_) => {
                let fallback = std::env::temp_dir().join(format!("{prefix}-{hex8}"));
                fs::create_dir_all(&fallback).expect("create fallback short socket dir");
                fallback
            }
        };
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(unix)]
impl Drop for ShortSocketDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

async fn poll_until_count(
    source: &ZeekSource,
    expected: usize,
    wait: Duration,
) -> Vec<ikshaka_core::EventEnvelope> {
    let mut collected = Vec::new();
    let deadline = tokio::time::Instant::now() + wait;
    while collected.len() < expected && tokio::time::Instant::now() < deadline {
        match source.poll_batch(expected - collected.len()).await {
            Ok(batch) if !batch.is_empty() => collected.extend(batch),
            Ok(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            Err(CoreError::BackendUnavailable(_)) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(err) => panic!("unexpected poll_batch error: {err}"),
        }
    }
    collected
}

#[tokio::test]
async fn zeek_parses_all_five_log_types_epoch_iso8601_skew_line_cap_and_vault() {
    let base_ingest = Utc.with_ymd_and_hms(2026, 12, 7, 18, 30, 0).unwrap();
    let cfg = ZeekConfig {
        source_instance: "zeek-core-01".to_owned(),
        tenant_scope: "prod-dmz".to_owned(),
        max_line_bytes: 512,
        ..ZeekConfig::default()
    };

    // 1. conn.log with float epoch ts
    let epoch_ts = base_ingest.timestamp() as f64 + 0.125;
    let conn_line = format!(
        r#"{{"ts":{epoch_ts},"uid":"Cconn01","id.orig_h":"10.42.0.15","id.orig_p":51530,"id.resp_h":"203.0.113.77","id.resp_p":443,"proto":"tcp","service":"ssl","conn_state":"SF"}}"#
    );
    let conn_env =
        parse_zeek_json_line(&conn_line, Some(ZeekLogKind::Conn), &cfg, base_ingest, None)
            .expect("parse conn.log");
    assert_eq!(conn_env.schema_version, 1);
    assert_eq!(conn_env.source_kind, SourceKind::Zeek);
    assert_eq!(conn_env.source_instance, "zeek-core-01");
    assert_eq!(conn_env.tenant_scope, "prod-dmz");
    assert_eq!(conn_env.severity, Severity::Info);
    assert!(conn_env.quality_flags.is_empty());
    conn_env.verify_integrity().expect("conn integrity valid");
    let tuple = conn_env.network_tuple.as_ref().expect("network tuple");
    assert_eq!(tuple.src_ip, IpAddr::V4(Ipv4Addr::new(10, 42, 0, 15)));
    assert_eq!(tuple.src_port, 51530);
    assert_eq!(tuple.dst_ip, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)));
    assert_eq!(tuple.dst_port, 443);
    assert_eq!(tuple.proto, "tcp");
    assert_eq!(tuple.flow_id.as_deref(), Some("Cconn01"));

    // 2. dns.log with ISO8601 ts, query, and answers (IP + CNAME domain)
    let dns_line = r#"{"ts":"2026-12-07T18:29:59.500000Z","uid":"Cdns01","id.orig_h":"10.42.0.15","id.orig_p":53000,"id.resp_h":"198.51.100.53","id.resp_p":53,"proto":"udp","query":"BEACON.BADACTOR.INVALID.","answers":["cname.badactor.invalid","203.0.113.77"]}"#;
    let dns_env = parse_zeek_json_line(dns_line, Some(ZeekLogKind::Dns), &cfg, base_ingest, None)
        .expect("parse dns.log");
    dns_env.verify_integrity().expect("dns integrity valid");
    assert!(
        dns_env
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Domain && e.id == "beacon.badactor.invalid")
    );
    assert!(
        dns_env
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Domain && e.id == "cname.badactor.invalid")
    );
    assert!(
        dns_env
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Ip && e.id == "203.0.113.77")
    );

    // 3. http.log with +12s clock skew (ISO8601 +0000), host, and uri
    let http_line = r#"{"ts":"2026-12-07T18:30:12.000000+0000","uid":"Chttp01","id.orig_h":"10.42.0.15","id.orig_p":49152,"id.resp_h":"203.0.113.77","id.resp_p":80,"method":"GET","host":"c2.badactor.invalid:8080","uri":"/api/v1/beacon"}"#;
    let http_env =
        parse_zeek_json_line(http_line, Some(ZeekLogKind::Http), &cfg, base_ingest, None)
            .expect("parse http.log");
    assert_eq!(http_env.source_ts, base_ingest + TimeDelta::seconds(12));
    assert_eq!(http_env.quality_flags, vec![QualityFlag::ClockSkewWarn]);
    http_env.verify_integrity().expect("http integrity valid");
    let http_domain = http_env
        .entities
        .iter()
        .find(|e| e.kind == EntityKind::Domain && e.id == "c2.badactor.invalid")
        .expect("HTTP host domain entity");
    assert_eq!(
        http_domain.attributes.get("http_uri").map(String::as_str),
        Some("/api/v1/beacon")
    );

    // 4. ssl.log with server_name and ja3
    let ssl_line = r#"{"ts":1796668200.25,"uid":"CssL01","id.orig_h":"10.42.0.15","id.orig_p":49200,"id.resp_h":"203.0.113.77","id.resp_p":443,"server_name":"tls.badactor.invalid","ja3":"769,47-53-5-10-49161,0-10-11,23-24,0"}"#;
    let ssl_env = parse_zeek_json_line(ssl_line, Some(ZeekLogKind::Ssl), &cfg, base_ingest, None)
        .expect("parse ssl.log");
    ssl_env.verify_integrity().expect("ssl integrity valid");
    let ssl_domain = ssl_env
        .entities
        .iter()
        .find(|e| e.kind == EntityKind::Domain && e.id == "tls.badactor.invalid")
        .expect("SSL server_name entity");
    assert_eq!(
        ssl_domain.attributes.get("ja3").map(String::as_str),
        Some("769,47-53-5-10-49161,0-10-11,23-24,0")
    );

    // 5. notice.log with note, msg, severity, Rule entity, MITRE tags, and vaulted raw_ref
    let dir = TempDirGuard::new("zeek-vault-unit");
    let vault = Arc::new(
        FsArtifactVault::open(VaultConfig::new(dir.path().join("vault"), 1024 * 1024))
            .expect("open vault"),
    );
    let notice_line = r#"{"ts":1796668188.0,"uid":"Cnotice01","id.orig_h":"10.42.0.15","id.orig_p":49152,"id.resp_h":"203.0.113.77","id.resp_p":443,"note":"C2::Beacon_Detected","msg":"Periodic HTTPS beacon observed","actions":["Notice::ACTION_ALARM"],"tags":["TA0011","attack.t1071.001"]}"#;
    let raw_id = vault
        .store(notice_line.as_bytes(), BusPriority::P0)
        .await
        .expect("store raw notice");
    let notice_env = parse_zeek_json_line(
        notice_line,
        Some(ZeekLogKind::Notice),
        &cfg,
        base_ingest,
        Some(raw_id.clone()),
    )
    .expect("parse notice.log");
    assert_eq!(notice_env.severity, Severity::High);
    assert_eq!(notice_env.quality_flags, vec![QualityFlag::ClockSkewWarn]);
    assert_eq!(notice_env.raw_ref, Some(raw_id.clone()));
    assert_eq!(
        vault.load(&raw_id).await.expect("load vaulted bytes"),
        notice_line.as_bytes()
    );
    assert_eq!(
        notice_env.mitre_tactics,
        vec!["command-and-control".to_owned(), "T1071.001".to_owned()]
    );
    let rule_ent = notice_env
        .entities
        .iter()
        .find(|e| e.kind == EntityKind::Rule && e.id == "C2::Beacon_Detected")
        .expect("notice Rule entity");
    assert_eq!(
        rule_ent.attributes.get("msg").map(String::as_str),
        Some("Periodic HTTPS beacon observed")
    );
    notice_env
        .verify_integrity()
        .expect("notice integrity valid");

    // 6. Nested `id` object + ssl.log without server_name still preserves ja3 as Rule entity
    let nested_ssl = r#"{"ts":1796668200.5,"uid":"CssL-no-sni","id":{"orig_h":"10.42.0.15","orig_p":49201,"resp_h":"203.0.113.77","resp_p":443},"ja3":"abcdef0123456789abcdef0123456789"}"#;
    let nested_env =
        parse_zeek_json_line(nested_ssl, Some(ZeekLogKind::Ssl), &cfg, base_ingest, None)
            .expect("parse nested ssl.log without SNI");
    assert_eq!(nested_env.network_tuple.as_ref().unwrap().dst_port, 443);
    assert!(nested_env.entities.iter().any(|e| {
        e.kind == EntityKind::Rule
            && e.attributes.get("ja3").map(String::as_str)
                == Some("abcdef0123456789abcdef0123456789")
    }));

    // 7. max_line_bytes rejection
    let oversized = format!(r#"{{"ts":1796668200.0,"pad":"{}"}}"#, "x".repeat(600));
    let err = parse_zeek_json_line(&oversized, Some(ZeekLogKind::Conn), &cfg, base_ingest, None)
        .expect_err("oversized line rejected");
    assert!(matches!(err, IngestError::FrameTooLarge { .. }));

    // 8. ZeekConfig validation checks
    assert!(
        ZeekConfig {
            source_instance: "  ".to_owned(),
            ..ZeekConfig::default()
        }
        .validate()
        .is_err()
    );
    assert!(
        ZeekConfig {
            transport: ZeekTransport::WebSocket {
                url: "http://127.0.0.1:8080".to_owned(),
                ca_pem: None,
                topics: Vec::new(),
            },
            ..ZeekConfig::default()
        }
        .validate()
        .is_err()
    );
    assert!(
        ZeekConfig {
            transport: ZeekTransport::ZeroMq {
                endpoint: "udp://127.0.0.1:5555".to_owned(),
                topic: String::new(),
            },
            ..ZeekConfig::default()
        }
        .validate()
        .is_err()
    );
}

#[tokio::test]
async fn zeek_json_dir_watches_all_logs_append_rotation_cursor_resume_and_skew() {
    let dir = TempDirGuard::new("zeek-json-dir");
    let log_dir = dir.path().join("logs");
    fs::create_dir_all(&log_dir).expect("create log dir");

    let cursor_store = Arc::new(
        CursorDedupStore::open(dir.path().join("cursors.redb"), 1024).expect("open cursor store"),
    );
    let vault = Arc::new(
        FsArtifactVault::open(VaultConfig::new(dir.path().join("vault"), 4 * 1024 * 1024))
            .expect("open vault"),
    );
    let bus = Arc::new(
        PriorityEventBus::open(BusConfig::default(), dir.path().join("bus.redb"))
            .expect("open bus"),
    );

    let now = Utc::now();
    let now_epoch = now.timestamp() as f64;
    let skewed_epoch = (now + TimeDelta::seconds(12)).timestamp() as f64;

    // Seed all 5 log files plus an oversized line in conn.log
    let oversized_conn = format!(
        r#"{{"ts":{now_epoch},"uid":"Cbig","note":"{}"}}"#,
        "A".repeat(4096)
    );
    fs::write(
        log_dir.join("conn.log"),
        format!(
            "{oversized_conn}\n{{\"ts\":{now_epoch},\"uid\":\"Cinit-conn\",\"id.orig_h\":\"10.42.0.15\",\"id.orig_p\":51000,\"id.resp_h\":\"203.0.113.77\",\"id.resp_p\":443,\"proto\":\"tcp\"}}\n"
        ),
    )
    .expect("write conn.log");
    fs::write(
        log_dir.join("dns.log"),
        format!(
            "{{\"ts\":\"{}\",\"uid\":\"Cinit-dns\",\"id.orig_h\":\"10.42.0.15\",\"id.orig_p\":51001,\"id.resp_h\":\"198.51.100.53\",\"id.resp_p\":53,\"proto\":\"udp\",\"query\":\"beacon.badactor.invalid\",\"answers\":[\"203.0.113.77\"]}}\n",
            now.to_rfc3339()
        ),
    )
    .expect("write dns.log");
    fs::write(
        log_dir.join("http.log"),
        format!(
            "{{\"ts\":{skewed_epoch},\"uid\":\"Cinit-http\",\"id.orig_h\":\"10.42.0.15\",\"id.orig_p\":51002,\"id.resp_h\":\"203.0.113.77\",\"id.resp_p\":80,\"host\":\"c2.badactor.invalid\",\"uri\":\"/stage2\"}}\n"
        ),
    )
    .expect("write http.log");
    fs::write(
        log_dir.join("ssl.log"),
        format!(
            "{{\"ts\":{now_epoch},\"uid\":\"Cinit-ssl\",\"id.orig_h\":\"10.42.0.15\",\"id.orig_p\":51003,\"id.resp_h\":\"203.0.113.77\",\"id.resp_p\":443,\"server_name\":\"tls.badactor.invalid\",\"ja3\":\"deadbeefcafebabe0123456789abcdef\"}}\n"
        ),
    )
    .expect("write ssl.log");
    fs::write(
        log_dir.join("notice.log"),
        format!(
            "{{\"ts\":{now_epoch},\"uid\":\"Cinit-notice\",\"id.orig_h\":\"10.42.0.15\",\"id.orig_p\":51004,\"id.resp_h\":\"203.0.113.77\",\"id.resp_p\":443,\"note\":\"C2::Beacon\",\"msg\":\"Beacon notice\",\"actions\":[\"Notice::ACTION_ALARM\"],\"mitre\":[\"TA0011\"]}}\n"
        ),
    )
    .expect("write notice.log");

    let cfg = ZeekConfig {
        transport: ZeekTransport::JsonDir(log_dir.clone()),
        source_instance: "zeek-dir-01".to_owned(),
        tenant_scope: "corp".to_owned(),
        max_line_bytes: 2048,
        poll_interval: Duration::from_millis(50),
        ..ZeekConfig::default()
    };

    let src1 = ZeekSource::new(cfg.clone())
        .with_cursor_store(cursor_store.clone())
        .with_vault(vault.clone())
        .with_bus(bus.clone());
    src1.start().await.expect("start ZeekSource JsonDir #1");
    assert!(src1.health_status().await.expect("healthy"));

    let initial = poll_until_count(&src1, 5, Duration::from_secs(3)).await;
    assert_eq!(
        initial.len(),
        5,
        "all 5 valid initial Zeek records ingested"
    );
    assert_eq!(
        src1.rejected_line_count(),
        1,
        "oversized line counted and skipped without stalling"
    );
    assert!(initial.iter().all(|e| e.raw_ref.is_some()));
    assert!(
        initial
            .iter()
            .any(|e| e.quality_flags.contains(&QualityFlag::ClockSkewWarn)),
        "+12s http.log record flagged with ClockSkewWarn"
    );

    // Live append + partial-line flush on conn.log
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(log_dir.join("conn.log"))
            .expect("open conn.log append");
        write!(
            f,
            "{{\"ts\":{now_epoch},\"uid\":\"Clive-partial\",\"id.orig_h\":\"10.42.0.20\","
        )
        .expect("write partial line");
        f.flush().expect("flush partial");
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        src1.poll_batch(10).await.expect("poll").is_empty(),
        "partial line without newline must not emit prematurely"
    );
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(log_dir.join("conn.log"))
            .expect("open conn.log complete");
        writeln!(
            f,
            "\"id.orig_p\":52000,\"id.resp_h\":\"198.51.100.9\",\"id.resp_p\":8443,\"proto\":\"tcp\"}}"
        )
        .expect("complete partial line");
        f.flush().expect("flush complete");
    }
    let appended = poll_until_count(&src1, 1, Duration::from_secs(3)).await;
    assert_eq!(appended.len(), 1);
    assert_eq!(
        appended[0]
            .network_tuple
            .as_ref()
            .unwrap()
            .flow_id
            .as_deref(),
        Some("Clive-partial")
    );

    // Log rotation Case A: rename conn.log -> conn.log.1 and recreate conn.log
    fs::rename(log_dir.join("conn.log"), log_dir.join("conn.log.1")).expect("rotate rename");
    fs::write(
        log_dir.join("conn.log"),
        format!(
            "{{\"ts\":{now_epoch},\"uid\":\"Crot-rename\",\"id.orig_h\":\"10.42.0.30\",\"id.orig_p\":53000,\"id.resp_h\":\"203.0.113.88\",\"id.resp_p\":80,\"proto\":\"tcp\"}}\n"
        ),
    )
    .expect("write rotated conn.log");
    let rot_rename = poll_until_count(&src1, 1, Duration::from_secs(3)).await;
    assert_eq!(rot_rename.len(), 1);
    assert_eq!(
        rot_rename[0]
            .network_tuple
            .as_ref()
            .unwrap()
            .flow_id
            .as_deref(),
        Some("Crot-rename")
    );

    // Log rotation Case B: truncate dns.log in place and write shorter new line
    fs::write(
        log_dir.join("dns.log"),
        format!(
            "{{\"ts\":{now_epoch},\"uid\":\"Crot-trunc\",\"id.orig_h\":\"10.42.0.31\",\"id.orig_p\":53001,\"id.resp_h\":\"198.51.100.53\",\"id.resp_p\":53,\"proto\":\"udp\",\"query\":\"trunc.badactor.invalid\"}}\n"
        ),
    )
    .expect("truncate and write dns.log");
    let rot_trunc = poll_until_count(&src1, 1, Duration::from_secs(3)).await;
    assert_eq!(rot_trunc.len(), 1);
    assert_eq!(
        rot_trunc[0]
            .network_tuple
            .as_ref()
            .unwrap()
            .flow_id
            .as_deref(),
        Some("Crot-trunc")
    );

    src1.stop().await;

    // Append while stopped, then start ZeekSource #2 with same CursorDedupStore
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(log_dir.join("http.log"))
            .expect("open http.log append");
        writeln!(
            f,
            "{{\"ts\":{now_epoch},\"uid\":\"Cresume-http\",\"id.orig_h\":\"10.42.0.40\",\"id.orig_p\":54000,\"id.resp_h\":\"203.0.113.99\",\"id.resp_p\":80,\"host\":\"resume.badactor.invalid\",\"uri\":\"/check\"}}"
        )
        .expect("append offline line");
    }

    let src2 = ZeekSource::new(cfg)
        .with_cursor_store(cursor_store)
        .with_vault(vault.clone());
    src2.start().await.expect("start ZeekSource JsonDir #2");
    let resumed = poll_until_count(&src2, 1, Duration::from_secs(3)).await;
    assert_eq!(
        resumed.len(),
        1,
        "cursor resume must read only the 1 new offline line"
    );
    assert_eq!(
        resumed[0]
            .network_tuple
            .as_ref()
            .unwrap()
            .flow_id
            .as_deref(),
        Some("Cresume-http")
    );
    // Confirm no duplicates follow
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(src2.poll_batch(10).await.expect("poll empty").is_empty());
    src2.stop().await;

    // Verify bus received initial events (including P0 notice)
    let mut bus_count = 0usize;
    while let Some(msg) = bus.recv().await.expect("bus recv") {
        if matches!(msg.payload, BusPayload::Event(_)) {
            bus_count += 1;
        }
        if bus_count >= 5 {
            break;
        }
    }
    assert!(bus_count >= 5);
}

#[tokio::test]
async fn zeek_json_dir_rapid_concurrent_rename_and_truncate_rotation_emits_no_duplicates() {
    let dir = TempDirGuard::new("zeek-rapid-rot");
    let log_dir = dir.path().join("logs");
    fs::create_dir_all(&log_dir).expect("create log dir");

    let cursor_store = Arc::new(
        CursorDedupStore::open(dir.path().join("cursors.redb"), 1024).expect("open cursor store"),
    );
    let now_epoch = Utc::now().timestamp() as f64;
    let conn_path = log_dir.join("conn.log");
    let dns_path = log_dir.join("dns.log");

    // Seed initial long line (>128 bytes) so head_fingerprint is populated.
    fs::write(
        &conn_path,
        format!(
            "{{\"ts\":{now_epoch},\"uid\":\"Crapid-seed-conn\",\"id.orig_h\":\"10.42.0.15\",\"id.orig_p\":51000,\"id.resp_h\":\"203.0.113.77\",\"id.resp_p\":443,\"proto\":\"tcp\",\"service\":\"ssl\"}}\n"
        ),
    )
    .expect("seed conn.log");
    fs::write(
        &dns_path,
        format!(
            "{{\"ts\":{now_epoch},\"uid\":\"Crapid-seed-dns\",\"id.orig_h\":\"10.42.0.15\",\"id.orig_p\":51001,\"id.resp_h\":\"198.51.100.53\",\"id.resp_p\":53,\"proto\":\"udp\",\"query\":\"seed.badactor.invalid\",\"answers\":[\"203.0.113.77\",\"198.51.100.88\"]}}\n"
        ),
    )
    .expect("seed dns.log");

    let src = ZeekSource::new(ZeekConfig {
        transport: ZeekTransport::JsonDir(log_dir.clone()),
        source_instance: "zeek-rapid-rot".to_owned(),
        poll_interval: Duration::from_millis(1),
        ..ZeekConfig::default()
    })
    .with_cursor_store(cursor_store);

    src.start().await.expect("start ZeekSource");
    let seed = poll_until_count(&src, 2, Duration::from_secs(3)).await;
    assert_eq!(seed.len(), 2);

    // Hammer rename-recreate and truncate-in-place rotations while 1ms scanner + notify run concurrently.
    for idx in 0..25usize {
        let uid_rot = format!("Crapid-rot-{idx:02}");
        let rot_line = format!(
            "{{\"ts\":{now_epoch},\"uid\":\"{uid_rot}\",\"id.orig_h\":\"10.42.0.30\",\"id.orig_p\":{},\"id.resp_h\":\"203.0.113.88\",\"id.resp_p\":80,\"proto\":\"tcp\"}}\n",
            53000 + idx
        );
        fs::rename(&conn_path, log_dir.join(format!("conn.log.{idx}"))).expect("rename conn.log");
        fs::write(&conn_path, &rot_line).expect("recreate conn.log");

        let evs_rot = poll_until_count(&src, 1, Duration::from_secs(3)).await;
        assert_eq!(evs_rot.len(), 1, "expected 1 event on rename iter {idx}");
        assert_eq!(
            evs_rot[0]
                .network_tuple
                .as_ref()
                .and_then(|n| n.flow_id.as_deref()),
            Some(uid_rot.as_str()),
            "rename rotation iter {idx} must emit exact rotated uid without stale duplicates"
        );

        let uid_trunc = format!("Crapid-trunc-{idx:02}");
        let trunc_line = format!(
            "{{\"ts\":{now_epoch},\"uid\":\"{uid_trunc}\",\"id.orig_h\":\"10.42.0.31\",\"id.orig_p\":{},\"id.resp_h\":\"198.51.100.53\",\"id.resp_p\":53,\"proto\":\"udp\",\"query\":\"rot{idx}.badactor.invalid\"}}\n",
            54000 + idx
        );
        fs::write(&dns_path, &trunc_line).expect("truncate dns.log");

        let evs_trunc = poll_until_count(&src, 1, Duration::from_secs(3)).await;
        assert_eq!(
            evs_trunc.len(),
            1,
            "expected 1 event on truncate iter {idx}"
        );
        assert_eq!(
            evs_trunc[0]
                .network_tuple
                .as_ref()
                .and_then(|n| n.flow_id.as_deref()),
            Some(uid_trunc.as_str()),
            "truncate rotation iter {idx} must not receive duplicate rename event"
        );
    }

    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(
        src.poll_batch(10).await.expect("poll trailing").is_empty(),
        "no trailing duplicate events after rapid rotations"
    );
    src.stop().await;
}

#[tokio::test]
async fn zeek_websocket_loopback_ws_and_mtls_wss_with_backpressure() {
    ensure_ring_crypto_provider();
    let dir = TempDirGuard::new("zeek-ws-tests");
    let vault = Arc::new(
        FsArtifactVault::open(VaultConfig::new(dir.path().join("vault"), 2 * 1024 * 1024))
            .expect("open vault"),
    );

    // Part A: Plain loopback ws:// with topic subscription handshake and all 5 log types
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ws");
    let ws_addr: SocketAddr = ws_listener.local_addr().expect("ws addr");
    let now_epoch = Utc::now().timestamp() as f64;

    let ws_server = tokio::spawn(async move {
        let (stream, _) = ws_listener.accept().await.expect("accept ws");
        let mut ws = accept_async(stream).await.expect("ws handshake");
        let sub_msg = ws
            .next()
            .await
            .expect("topic sub frame")
            .expect("valid ws frame");
        let sub_text = sub_msg.into_text().expect("text topics");
        assert!(sub_text.contains("/zeek/logs/"));

        ws.send(WsMessage::Text(
            r#"{"type":"ack","endpoint":"zeek-ws-test","version":"1.0"}"#.into(),
        ))
        .await
        .expect("send ack");
        let oversized_ws = format!(
            r#"{{"ts":{now_epoch},"uid":"Cbigws","pad":"{}"}}"#,
            "Z".repeat(4096)
        );
        ws.send(WsMessage::Text(oversized_ws.into()))
            .await
            .expect("send oversized ws frame");

        let frames = [
            format!(
                r#"{{"topic":"/zeek/logs/conn","data":{{"ts":{now_epoch},"uid":"Cws-conn","id.orig_h":"10.42.0.15","id.orig_p":50001,"id.resp_h":"203.0.113.77","id.resp_p":443,"proto":"tcp"}}}}"#
            ),
            format!(
                r#"{{"ts":{now_epoch},"uid":"Cws-dns","id.orig_h":"10.42.0.15","id.orig_p":50002,"id.resp_h":"198.51.100.53","id.resp_p":53,"proto":"udp","query":"ws.badactor.invalid","answers":["203.0.113.77"]}}"#
            ),
            format!(
                r#"{{"ts":{now_epoch},"uid":"Cws-notice","id.orig_h":"10.42.0.15","id.orig_p":50003,"id.resp_h":"203.0.113.77","id.resp_p":443,"note":"C2::Ws_Beacon","msg":"WS C2 beacon","actions":["Notice::ACTION_ALARM"]}}"#
            ),
        ];
        for frame in frames {
            ws.send(WsMessage::Text(frame.into()))
                .await
                .expect("send ws frame");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    });

    let ws_src = ZeekSource::new(ZeekConfig {
        transport: ZeekTransport::WebSocket {
            url: format!("ws://127.0.0.1:{}/v1/messages/json", ws_addr.port()),
            ca_pem: None,
            topics: vec!["/zeek/logs/".to_owned()],
        },
        source_instance: "zeek-ws-plain".to_owned(),
        max_line_bytes: 1024,
        ..ZeekConfig::default()
    })
    .with_vault(vault.clone());

    ws_src.start().await.expect("start ws:// source");
    let ws_events = poll_until_count(&ws_src, 3, Duration::from_secs(3)).await;
    assert_eq!(ws_events.len(), 3);
    assert_eq!(
        ws_src.rejected_line_count(),
        1,
        "oversized WS frame must be rejected cleanly"
    );
    assert!(
        ws_events
            .iter()
            .all(|e| e.source_kind == SourceKind::Zeek && e.raw_ref.is_some())
    );
    assert!(ws_events.iter().any(|e| e.severity == Severity::High));
    ws_src.stop().await;
    ws_server.await.expect("ws server exit");

    // Part B: mTLS wss:// using LoopbackMtlsPki (reject untrusted cert, accept trusted cert + rate-limit backpressure)
    let pki = LoopbackMtlsPki::generate("ikshaka-zeek-ws").expect("generate mTLS PKI");
    let server_cfg = build_mtls_server_config(
        pki.server_cert_pem.as_bytes(),
        pki.server_key_pem.as_bytes(),
        pki.ca_cert_pem.as_bytes(),
    )
    .expect("server mtls cfg");
    let acceptor = build_tls_acceptor(server_cfg);
    let wss_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind wss");
    let wss_addr = wss_listener.local_addr().expect("wss addr");

    let wss_server = tokio::spawn(async move {
        // 1. Reject untrusted client cert
        let (stream1, _) = wss_listener.accept().await.expect("accept untrusted");
        assert!(
            acceptor.accept(stream1).await.is_err(),
            "untrusted mTLS client must be rejected at TLS handshake"
        );

        // 2. Accept trusted mTLS client and send burst of info + critical events
        let (stream2, _) = wss_listener.accept().await.expect("accept trusted");
        let tls_stream = acceptor.accept(stream2).await.expect("trusted mTLS ok");
        let mut wss = accept_async(tls_stream).await.expect("wss upgrade ok");
        let _sub = wss.next().await;

        for idx in 0..12 {
            let msg = if idx % 4 == 0 {
                format!(
                    r#"{{"ts":{now_epoch},"uid":"Cwss-p0-{idx}","id.orig_h":"10.42.0.15","id.orig_p":51000,"id.resp_h":"203.0.113.77","id.resp_p":443,"note":"C2::Critical_{idx}","msg":"Critical P0 alert","actions":["Notice::ACTION_DROP"]}}"#
                )
            } else {
                format!(
                    r#"{{"ts":{now_epoch},"uid":"Cwss-p2-{idx}","id.orig_h":"10.42.0.15","id.orig_p":51001,"id.resp_h":"203.0.113.77","id.resp_p":80,"proto":"tcp"}}"#
                )
            };
            wss.send(WsMessage::Text(msg.into()))
                .await
                .expect("send wss frame");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    });

    // Untrusted client fails start()
    let bad_wss = ZeekSource::new(ZeekConfig {
        transport: ZeekTransport::WebSocket {
            url: format!("wss://localhost:{}/v1/messages/json", wss_addr.port()),
            ca_pem: Some(pki.ca_cert_pem.as_bytes().to_vec()),
            topics: vec!["/zeek/logs/".to_owned()],
        },
        ws_client_identity: Some(ZeekWsClientIdentity::new(
            pki.untrusted_client_cert_pem.as_bytes().to_vec(),
            pki.untrusted_client_key_pem.as_bytes().to_vec(),
        )),
        ..ZeekConfig::default()
    });
    assert!(
        bad_wss.start().await.is_err(),
        "untrusted mTLS client must fail wss:// connection"
    );

    // Trusted mTLS client succeeds and enforces ING-03 rate-limit shedding on P2 while preserving all P0
    let good_wss = ZeekSource::new(ZeekConfig {
        transport: ZeekTransport::WebSocket {
            url: format!("wss://localhost:{}/v1/messages/json", wss_addr.port()),
            ca_pem: Some(pki.ca_cert_pem.as_bytes().to_vec()),
            topics: vec!["/zeek/logs/".to_owned()],
        },
        source_instance: "zeek-wss-mtls".to_owned(),
        rate_limit: RateLimitConfig {
            capacity: 2,
            refill_per_sec: 0.1,
            max_frame_bytes: 64 * 1024,
            max_line_bytes: 64 * 1024,
            max_tracked_sources: 32,
        },
        ws_client_identity: Some(ZeekWsClientIdentity::new(
            pki.ro_client_cert_pem.as_bytes().to_vec(),
            pki.ro_client_key_pem.as_bytes().to_vec(),
        )),
        ..ZeekConfig::default()
    });
    good_wss.start().await.expect("trusted mTLS wss:// starts");

    // Wait for the 3 P0 critical notices (indices 0, 4, 8) + some allowed P2s
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut wss_events = Vec::new();
    while tokio::time::Instant::now() < deadline {
        if let Ok(batch) = good_wss.poll_batch(32).await {
            wss_events.extend(batch);
        }
        let p0_count = wss_events
            .iter()
            .filter(|e| e.severity == Severity::Critical)
            .count();
        if p0_count == 3 && good_wss.shed_count() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let p0_count = wss_events
        .iter()
        .filter(|e| e.severity == Severity::Critical)
        .count();
    assert_eq!(p0_count, 3, "all 3 P0 notices must bypass rate throttling");
    assert!(
        good_wss.shed_count() >= 5,
        "excess P2 conn events must be shed under backpressure (shed={})",
        good_wss.shed_count()
    );
    good_wss.stop().await;
    wss_server.await.expect("wss server clean");

    // Part C: CA-only TLS wss:// (no client cert) + untrusted server CA rejection
    let server_tls_only =
        rustls::ServerConfig::builder_with_provider(ensure_ring_crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_no_client_auth()
            .with_single_cert(
                load_certs_from_pem(pki.server_cert_pem.as_bytes()).expect("srv cert"),
                load_private_key_from_pem(pki.server_key_pem.as_bytes()).expect("srv key"),
            )
            .expect("server tls-only cfg");
    let tls_only_acceptor = build_tls_acceptor(Arc::new(server_tls_only));
    let tls_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tls-only");
    let tls_addr = tls_listener.local_addr().expect("tls-only addr");

    let tls_server = tokio::spawn(async move {
        // Untrusted CA client aborts handshake
        let (s1, _) = tls_listener.accept().await.expect("accept 1");
        let _ = tls_only_acceptor.accept(s1).await;
        // Trusted CA client completes wss://
        let (s2, _) = tls_listener.accept().await.expect("accept 2");
        let stream = tls_only_acceptor.accept(s2).await.expect("tls accept");
        let mut wss = accept_async(stream).await.expect("wss accept");
        let msg = format!(
            r#"{{"ts":{now_epoch},"uid":"Cwss-ca-only","id.orig_h":"10.42.0.15","id.orig_p":51111,"id.resp_h":"203.0.113.77","id.resp_p":443,"proto":"tcp"}}"#
        );
        wss.send(WsMessage::Text(msg.into()))
            .await
            .expect("send ca-only frame");
        tokio::time::sleep(Duration::from_millis(150)).await;
    });

    let wrong_ca = LoopbackMtlsPki::generate("wrong-ca").expect("wrong pki");
    let wrong_ca_ws = ZeekSource::new(ZeekConfig {
        transport: ZeekTransport::WebSocket {
            url: format!("wss://127.0.0.1:{}/v1/messages/json", tls_addr.port()),
            ca_pem: Some(wrong_ca.ca_cert_pem.as_bytes().to_vec()),
            topics: Vec::new(),
        },
        ..ZeekConfig::default()
    });
    assert!(
        wrong_ca_ws.start().await.is_err(),
        "server cert outside pinned CA must be rejected"
    );

    let ca_only_ws = ZeekSource::new(ZeekConfig {
        transport: ZeekTransport::WebSocket {
            url: format!("wss://127.0.0.1:{}/v1/messages/json", tls_addr.port()),
            ca_pem: Some(pki.ca_cert_pem.as_bytes().to_vec()),
            topics: Vec::new(),
        },
        source_instance: "zeek-wss-ca-only".to_owned(),
        ..ZeekConfig::default()
    });
    ca_only_ws.start().await.expect("CA-only wss:// starts");
    let ca_events = poll_until_count(&ca_only_ws, 1, Duration::from_secs(3)).await;
    assert_eq!(ca_events.len(), 1);
    ca_only_ws.stop().await;
    tls_server.await.expect("tls-only server clean");
}

#[tokio::test]
async fn zeek_zeromq_pub_sub_loopback_delivery() {
    let mut pub_sock = PubSocket::new();
    let mut monitor = pub_sock.monitor();
    let bound_ep = pub_sock
        .bind("tcp://127.0.0.1:0")
        .await
        .expect("bind ZMQ PubSocket");
    let endpoint_str = bound_ep.to_string();

    let zmq_src = ZeekSource::new(ZeekConfig {
        transport: ZeekTransport::ZeroMq {
            endpoint: endpoint_str,
            topic: "zeek.logs".to_owned(),
        },
        source_instance: "zeek-zmq-01".to_owned(),
        ..ZeekConfig::default()
    });
    zmq_src.start().await.expect("start ZeekSource ZeroMQ");

    // Wait for PubSocket to accept the SubSocket connection
    timeout(Duration::from_secs(3), async {
        while let Some(ev) = monitor.next().await {
            if matches!(ev, SocketEvent::Accepted(_, _)) {
                break;
            }
        }
    })
    .await
    .expect("PubSocket accepted SubSocket");

    // Allow ZMQ subscription frame [0x01, "zeek.logs"] to propagate to PubSocket reader task
    let now_epoch = Utc::now().timestamp() as f64;
    let payload_conn = format!(
        r#"{{"ts":{now_epoch},"uid":"Czmq-conn","id.orig_h":"10.42.0.15","id.orig_p":44000,"id.resp_h":"203.0.113.77","id.resp_p":443,"proto":"tcp"}}"#
    );
    let payload_notice = format!(
        r#"{{"ts":{now_epoch},"uid":"Czmq-notice","id.orig_h":"10.42.0.15","id.orig_p":44001,"id.resp_h":"203.0.113.77","id.resp_p":443,"note":"Exfil::Zmq_Test","msg":"ZMQ notice","actions":["Notice::ACTION_ALARM"]}}"#
    );

    let mut received = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    let mut sent_other = false;
    while tokio::time::Instant::now() < deadline {
        if !sent_other {
            // Unrelated topic must be filtered out by SUB
            let ignored_msg = ZmqMessage::from(format!(
                r#"other.topic {{"ts":{now_epoch},"uid":"Cignored","id.orig_h":"10.42.0.99","id.orig_p":1,"id.resp_h":"10.42.0.100","id.resp_p":2,"proto":"tcp"}}"#
            ));
            pub_sock
                .send(ignored_msg)
                .await
                .expect("send ignored topic");
            sent_other = true;
        }

        // Multipart [topic, payload]
        let multi = ZmqMessage::try_from(vec![
            bytes::Bytes::from_static(b"zeek.logs"),
            bytes::Bytes::from(payload_conn.clone()),
        ])
        .expect("multipart zmq msg");
        pub_sock.send(multi).await.expect("send multipart");

        // Single-frame "topic {json}"
        let single = ZmqMessage::from(format!("zeek.logs {payload_notice}"));
        pub_sock.send(single).await.expect("send single-frame");

        tokio::time::sleep(Duration::from_millis(40)).await;
        if let Ok(batch) = zmq_src.poll_batch(32).await {
            received.extend(batch);
        }
        let has_conn = received.iter().any(|e| {
            e.network_tuple.as_ref().and_then(|n| n.flow_id.as_deref()) == Some("Czmq-conn")
        });
        let has_notice = received.iter().any(|e| {
            e.network_tuple.as_ref().and_then(|n| n.flow_id.as_deref()) == Some("Czmq-notice")
        });
        if has_conn && has_notice {
            break;
        }
    }

    assert!(
        received.iter().any(|e| {
            e.network_tuple.as_ref().and_then(|n| n.flow_id.as_deref()) == Some("Czmq-conn")
        }),
        "must receive multipart ZMQ Zeek conn event"
    );
    assert!(
        received.iter().any(|e| {
            e.network_tuple.as_ref().and_then(|n| n.flow_id.as_deref()) == Some("Czmq-notice")
                && e.severity == Severity::High
        }),
        "must receive single-frame ZMQ Zeek notice event"
    );
    assert!(
        !received.iter().any(|e| {
            e.network_tuple.as_ref().and_then(|n| n.flow_id.as_deref()) == Some("Cignored")
        }),
        "unrelated ZMQ topic must not be ingested"
    );
    for env in &received {
        assert_eq!(env.source_kind, SourceKind::Zeek);
        env.verify_integrity().expect("ZMQ envelope integrity");
    }

    zmq_src.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn zeek_zeromq_ipc_pub_sub_loopback_delivery() {
    let dir = ShortSocketDirGuard::new("ikz");
    let sock_path = dir.path().join("z.sock");
    assert!(
        sock_path.as_os_str().len() < 100,
        "socket path `{}` must stay well under macOS SUN_LEN",
        sock_path.display()
    );
    let ipc_endpoint = format!("ipc://{}", sock_path.display());
    let mut pub_sock = PubSocket::new();
    let mut monitor = pub_sock.monitor();
    pub_sock
        .bind(&ipc_endpoint)
        .await
        .expect("bind ZMQ ipc:// PubSocket");

    let zmq_src = ZeekSource::new(ZeekConfig {
        transport: ZeekTransport::ZeroMq {
            endpoint: ipc_endpoint,
            topic: "zeek.ipc".to_owned(),
        },
        source_instance: "zeek-zmq-ipc".to_owned(),
        ..ZeekConfig::default()
    });
    zmq_src.start().await.expect("start ZMQ ipc:// SubSocket");

    timeout(Duration::from_secs(3), async {
        while let Some(ev) = monitor.next().await {
            if matches!(ev, SocketEvent::Accepted(_, _)) {
                break;
            }
        }
    })
    .await
    .expect("PubSocket accepted ipc:// SubSocket");

    let now_epoch = Utc::now().timestamp() as f64;
    let payload = format!(
        r#"{{"ts":{now_epoch},"uid":"Cipc-01","id.orig_h":"10.42.0.15","id.orig_p":44100,"id.resp_h":"203.0.113.77","id.resp_p":443,"proto":"tcp"}}"#
    );
    let mut received = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        let msg = ZmqMessage::try_from(vec![
            bytes::Bytes::from_static(b"zeek.ipc"),
            bytes::Bytes::from(payload.clone()),
        ])
        .expect("ipc msg");
        pub_sock.send(msg).await.expect("send ipc msg");
        tokio::time::sleep(Duration::from_millis(30)).await;
        if let Ok(batch) = zmq_src.poll_batch(8).await {
            received.extend(batch);
        }
        if !received.is_empty() {
            break;
        }
    }
    assert!(
        !received.is_empty(),
        "must receive ZeroMQ ipc:// Zeek event"
    );
    assert_eq!(
        received[0]
            .network_tuple
            .as_ref()
            .and_then(|n| n.flow_id.as_deref()),
        Some("Cipc-01")
    );
    zmq_src.stop().await;
}

#[cfg(unix)]
fn find_zeek_binary() -> Option<PathBuf> {
    if let Ok(output) = std::process::Command::new("zeek").arg("--version").output()
        && output.status.success()
    {
        return Some(PathBuf::from("zeek"));
    }
    for candidate in [
        "/opt/zeek/bin/zeek",
        "/usr/local/bin/zeek",
        "/opt/homebrew/bin/zeek",
        "/usr/bin/zeek",
    ] {
        let p = Path::new(candidate);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}

#[cfg(unix)]
#[tokio::test]
async fn zeek_pcap_replay_c2_beacon_dns_http() {
    let fixture_pcap = crate_root().join("tests/fixtures/pcaps/c2_beacon_dns_http.pcap");
    let packets = read_pcap_file(&fixture_pcap).expect("read committed c2_beacon_dns_http.pcap");
    assert!(packets.len() >= 4);
    for pkt in &packets {
        verify_packet_checksums(&pkt.data).expect("committed pcap checksums valid");
    }

    let Some(zeek_bin) = find_zeek_binary() else {
        if std::env::var_os("GITHUB_ACTIONS").is_some() {
            panic!("GITHUB_ACTIONS is set on Unix, but external `zeek` binary is missing");
        }
        eprintln!("NOT EXECUTED: external zeek binary absent locally");
        return;
    };

    let dir = TempDirGuard::new("zeek-pcap-replay");
    let output = std::process::Command::new(&zeek_bin)
        .current_dir(dir.path())
        .arg("-r")
        .arg(&fixture_pcap)
        .arg("-e")
        .arg("redef LogAscii::use_json=T;")
        .output()
        .expect("execute zeek -r");

    assert!(
        output.status.success(),
        "zeek -r failed (exit={:?}): stdout={} stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(dir.path().join("conn.log").is_file(), "conn.log missing");
    assert!(dir.path().join("dns.log").is_file(), "dns.log missing");
    assert!(dir.path().join("http.log").is_file(), "http.log missing");

    let conn_raw = fs::read_to_string(dir.path().join("conn.log")).expect("read conn.log");
    let dns_raw = fs::read_to_string(dir.path().join("dns.log")).expect("read dns.log");
    let http_raw = fs::read_to_string(dir.path().join("http.log")).expect("read http.log");

    let mut expected_lines = 0usize;
    let mut generated_logs = Vec::new();
    for entry in fs::read_dir(dir.path()).expect("read zeek output dir") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if path.extension().and_then(|e| e.to_str()) != Some("log")
            || matches!(
                name,
                "packet_filter.log"
                    | "loaded_scripts.log"
                    | "capture_loss.log"
                    | "stats.log"
                    | "reporter.log"
                    | "telemetry.log"
                    | "stderr.log"
                    | "stdout.log"
            )
        {
            continue;
        }
        let body = fs::read_to_string(&path).expect("read generated zeek log");
        let line_count = body.lines().filter(|l| !l.trim().is_empty()).count();
        expected_lines += line_count;
        generated_logs.push(format!("{name}:{line_count}"));
    }
    assert!(
        expected_lines >= 4,
        "expected >=4 eligible Zeek JSON lines across conn/dns/http logs, got {expected_lines} ({generated_logs:?})"
    );

    let vault = Arc::new(
        FsArtifactVault::open(VaultConfig::new(dir.path().join("vault"), 2 * 1024 * 1024))
            .expect("open vault"),
    );
    let src = ZeekSource::new(ZeekConfig {
        transport: ZeekTransport::JsonDir(dir.path().to_path_buf()),
        source_instance: "zeek-pcap-replay".to_owned(),
        ..ZeekConfig::default()
    })
    .with_vault(vault);

    src.start()
        .await
        .expect("start ZeekSource on zeek -r output");

    let mut events = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        match src.poll_batch(64).await {
            Ok(batch) if !batch.is_empty() => events.extend(batch),
            Ok(_) => {
                let has_dns = events.iter().any(|e| {
                    e.entities.iter().any(|ent| {
                        ent.kind == EntityKind::Domain && ent.id == "beacon.badactor.invalid"
                    })
                });
                let has_http = events.iter().any(|e| {
                    e.entities.iter().any(|ent| {
                        ent.kind == EntityKind::Domain && ent.id == "c2.badactor.invalid"
                    })
                });
                if events.len() >= expected_lines && has_dns && has_http {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(CoreError::BackendUnavailable(_)) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(err) => panic!("unexpected poll_batch error: {err}"),
        }
    }

    assert!(
        events.len() >= expected_lines,
        "expected all {expected_lines} events ({generated_logs:?}) from zeek -r replay, got {} (rejected={})",
        events.len(),
        src.rejected_line_count()
    );
    for env in &events {
        assert_eq!(env.schema_version, 1);
        assert_eq!(env.source_kind, SourceKind::Zeek);
        assert!(env.raw_ref.is_some());
        env.verify_integrity().expect("replayed event integrity");
    }
    assert!(
        events.iter().any(|e| {
            e.entities
                .iter()
                .any(|ent| ent.kind == EntityKind::Domain && ent.id == "beacon.badactor.invalid")
        }),
        "expected DNS domain beacon.badactor.invalid from zeek -r dns.log; dns.log={dns_raw}"
    );
    assert!(
        events.iter().any(|e| {
            e.entities
                .iter()
                .any(|ent| ent.kind == EntityKind::Domain && ent.id == "c2.badactor.invalid")
        }),
        "expected HTTP host domain c2.badactor.invalid from zeek -r http.log (events={}, expected_lines={expected_lines}, logs={generated_logs:?}); http.log={http_raw}; conn.log={conn_raw}",
        events.len()
    );
    src.stop().await;
}
