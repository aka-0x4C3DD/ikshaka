use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use chrono::{TimeDelta, TimeZone, Utc};
use ikshaka_core::{
    ActuatorKind, ArtifactVault, ContainmentActuator, ContainmentIntent, CoreError, EntityKind,
    QualityFlag, RedactionState, Severity, SourceKind, TelemetrySource,
};
#[cfg(unix)]
use ikshaka_core::{
    ApprovalGate, ApprovalRequest, ApprovalScope, ApprovalTicket, BlastRadiusTier,
    ContainmentOutcome, KillSwitch, KillTriggerSource, SecurityProfile,
};
use ikshaka_ingest::IngestError;
use ikshaka_ingest::pcap_util::{read_pcap_file, verify_packet_checksums};
use ikshaka_ingest::suricata::{
    SuricataConfig, SuricataSocketContainmentActuator, SuricataSource, SuricataTransport,
    ingest_eve_line, parse_eve_line,
};
#[cfg(unix)]
use ikshaka_policy::{
    AtomicKillSwitch, ContainmentCoordinator, PolicyApprovalGate, ProtectedAssets,
};
use ikshaka_storage::{CursorDedupStore, FsArtifactVault, VaultConfig};
use redis::AsyncCommands;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify};
use uuid::{Uuid, Version};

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
        static NEXT_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let pid = std::process::id();
        let seq = NEXT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = PathBuf::from(format!("/tmp/{prefix}-{pid}-{seq}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create short socket dir");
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

struct ChildGuard {
    child: Child,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn find_binary_on_path(names: &[&str], extra_candidates: &[&str]) -> Option<PathBuf> {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for name in names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    for candidate in extra_candidates {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return Some(path);
        }
    }
    None
}

async fn poll_until_count(
    source: &SuricataSource,
    expected: usize,
    timeout_dur: Duration,
) -> Vec<ikshaka_core::EventEnvelope> {
    let deadline = tokio::time::Instant::now() + timeout_dur;
    let mut collected = Vec::new();
    while collected.len() < expected && tokio::time::Instant::now() < deadline {
        let batch = source
            .poll_batch(expected - collected.len())
            .await
            .expect("poll_batch");
        if batch.is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        } else {
            collected.extend(batch);
        }
    }
    collected
}

#[tokio::test]
async fn eve_normalization_maps_all_event_types_entities_mitre_clock_skew_and_vault() {
    let dir = TempDirGuard::new("ikshaka-suricata-norm");
    let vault = Arc::new(
        FsArtifactVault::open(VaultConfig::new(dir.path().join("vault"), 2 * 1024 * 1024))
            .expect("open vault"),
    );
    let ingest_ts = Utc.with_ymd_and_hms(2026, 12, 7, 19, 0, 0).unwrap();
    let cfg = SuricataConfig {
        transport: SuricataTransport::EveFile(dir.path().join("eve.json")),
        source_instance: "suricata-edge-01".to_owned(),
        tenant_scope: "dmz".to_owned(),
        max_line_bytes: 4096,
        poll_interval: Duration::from_millis(25),
    };

    // 1. Alert event with SID/GID/rev, MITRE metadata, HTTP sub-object, and +12s clock skew
    let alert_line = r#"{"timestamp":"2026-12-07T18:59:48.123456+0000","flow_id":152837461928374,"event_type":"alert","src_ip":"10.42.0.15","src_port":49152,"dest_ip":"203.0.113.77","dest_port":80,"proto":"TCP","host":"sensor-01","alert":{"action":"allowed","gid":1,"signature_id":2010001,"rev":3,"signature":"ET C2 HTTP Beacon","category":"A Network Trojan was detected","severity":1,"metadata":{"mitre_tactic_id":["TA0011"],"mitre_tactic_name":["Command_and_Control"],"mitre_technique_id":["T1071.001"]}},"http":{"hostname":"c2.badactor.invalid","url":"/api/v1/beacon","http_method":"GET","status":200}}"#;
    let alert_env = ingest_eve_line(alert_line, &cfg, ingest_ts, Some(vault.as_ref()))
        .await
        .expect("alert line normalizes");
    alert_env.verify_integrity().expect("integrity valid");
    assert_eq!(alert_env.schema_version, 1);
    assert_eq!(alert_env.event_id.get_version(), Some(Version::SortRand));
    assert_eq!(alert_env.source_kind, SourceKind::Suricata);
    assert_eq!(alert_env.source_instance, "suricata-edge-01");
    assert_eq!(alert_env.tenant_scope, "dmz");
    assert_eq!(alert_env.host_id.as_deref(), Some("sensor-01"));
    assert_eq!(alert_env.severity, Severity::High);
    assert_eq!(alert_env.redaction_state, RedactionState::RawLocal);
    assert_eq!(alert_env.quality_flags, vec![QualityFlag::ClockSkewWarn]);
    assert_eq!(
        alert_env.mitre_tactics,
        vec!["command-and-control", "T1071.001"]
    );
    let tuple = alert_env.network_tuple.as_ref().expect("network tuple");
    assert_eq!(tuple.src_ip, IpAddr::V4(Ipv4Addr::new(10, 42, 0, 15)));
    assert_eq!(tuple.src_port, 49152);
    assert_eq!(tuple.dst_ip, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)));
    assert_eq!(tuple.dst_port, 80);
    assert_eq!(tuple.proto, "tcp");
    assert_eq!(tuple.flow_id.as_deref(), Some("152837461928374"));

    assert!(
        alert_env
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Ip && e.id == "10.42.0.15")
    );
    assert!(
        alert_env
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Ip && e.id == "203.0.113.77")
    );
    assert!(
        alert_env
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Domain && e.id == "c2.badactor.invalid")
    );
    let rule_ent = alert_env
        .entities
        .iter()
        .find(|e| e.kind == EntityKind::Rule)
        .expect("rule entity present");
    assert_eq!(
        rule_ent.attributes.get("sid").map(String::as_str),
        Some("2010001")
    );
    assert_eq!(
        rule_ent.attributes.get("gid").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        rule_ent.attributes.get("rev").map(String::as_str),
        Some("3")
    );

    let raw_ref = alert_env.raw_ref.clone().expect("raw_ref vaulted");
    assert_eq!(
        vault.load(&raw_ref).await.expect("load vaulted blob"),
        alert_line.as_bytes()
    );

    // 2. DNS event (within 5s skew boundary -> no ClockSkewWarn)
    let dns_line = r#"{"timestamp":"2026-12-07T18:59:55Z","flow_id":2002,"event_type":"dns","src_ip":"10.42.0.15","src_port":51530,"dest_ip":"198.51.100.53","dest_port":53,"proto":"UDP","dns":{"type":"answer","id":4919,"rrname":"beacon.badactor.invalid.","rrtype":"A","answers":[{"rrname":"beacon.badactor.invalid","rrtype":"A","rdata":"203.0.113.77"}]}}"#;
    let dns_env = parse_eve_line(dns_line, &cfg, ingest_ts).expect("dns parses");
    assert!(dns_env.quality_flags.is_empty());
    assert_eq!(dns_env.severity, Severity::Info);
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
            .any(|e| e.kind == EntityKind::Ip && e.id == "203.0.113.77")
    );

    // 3. HTTP event
    let http_line = r#"{"timestamp":"2026-12-07T18:59:58+0000","flow_id":"flow-http-3","event_type":"http","src_ip":"10.42.0.15","src_port":49152,"dest_ip":"203.0.113.77","dest_port":8080,"proto":"TCP","http":{"hostname":"Api.Badactor.Invalid:8080","url":"/beacon","http_method":"POST","status":200}}"#;
    let http_env = parse_eve_line(http_line, &cfg, ingest_ts).expect("http parses");
    assert!(
        http_env
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Domain && e.id == "api.badactor.invalid")
    );

    // 4. TLS event
    let tls_line = r#"{"timestamp":"2026-12-07T18:59:59+0000","flow_id":4004,"event_type":"tls","src_ip":"10.42.0.15","src_port":50123,"dest_ip":"198.51.100.99","dest_port":443,"proto":"TCP","tls":{"sni":"tls-c2.badactor.invalid","version":"TLS 1.3"}}"#;
    let tls_env = parse_eve_line(tls_line, &cfg, ingest_ts).expect("tls parses");
    assert!(
        tls_env
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Domain && e.id == "tls-c2.badactor.invalid")
    );

    // 5. Flow event
    let flow_line = r#"{"timestamp":"2026-12-07T18:59:59+0000","flow_id":5005,"event_type":"flow","src_ip":"10.42.0.15","src_port":49152,"dest_ip":"203.0.113.77","dest_port":80,"proto":"TCP","app_proto":"http","flow":{"pkts_toserver":4,"pkts_toclient":3,"state":"closed"}}"#;
    let flow_env = parse_eve_line(flow_line, &cfg, ingest_ts).expect("flow parses");
    assert_eq!(flow_env.severity, Severity::Info);
    assert_eq!(
        flow_env
            .network_tuple
            .as_ref()
            .and_then(|t| t.flow_id.as_deref()),
        Some("5005")
    );

    // 6. Anomaly event
    let anomaly_line = r#"{"timestamp":"2026-12-07T18:59:59+0000","flow_id":6006,"event_type":"anomaly","src_ip":"10.42.0.15","src_port":49152,"dest_ip":"203.0.113.77","dest_port":80,"proto":"TCP","anomaly":{"type":"applayer","event":"INVALID_HTTP_HEADER","layer":"proto_parser"}}"#;
    let anomaly_env = parse_eve_line(anomaly_line, &cfg, ingest_ts).expect("anomaly parses");
    assert_eq!(anomaly_env.severity, Severity::Medium);

    // 7. IPv6 + negative clock skew (source_ts 12s ahead of ingest_ts -> ClockSkewWarn)
    let ipv6_line = r#"{"timestamp":"2026-12-07T19:00:12+0000","flow_id":6007,"event_type":"alert","src_ip":"2001:db8::1","src_port":44444,"dest_ip":"2001:db8::2","dest_port":443,"proto":"TCP","alert":{"gid":1,"signature_id":2010002,"rev":1,"severity":3}}"#;
    let ipv6_env = parse_eve_line(ipv6_line, &cfg, ingest_ts).expect("ipv6 parses");
    assert_eq!(ipv6_env.severity, Severity::Low);
    assert_eq!(ipv6_env.quality_flags, vec![QualityFlag::ClockSkewWarn]);
    assert!(
        ipv6_env
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Ip && e.id == "2001:db8::1")
    );

    // 8. max_line_bytes enforcement
    let small_cfg = SuricataConfig {
        max_line_bytes: 64,
        ..cfg.clone()
    };
    let err = parse_eve_line(dns_line, &small_cfg, ingest_ts).expect_err("oversized line rejected");
    assert!(matches!(err, IngestError::FrameTooLarge { .. }));
}

#[tokio::test]
async fn eve_file_live_append_partial_line_truncation_rotation_line_cap_and_restart_resume() {
    let dir = TempDirGuard::new("ikshaka-suricata-evefile");
    let eve_path = dir.path().join("eve.json");
    let cursor_path = dir.path().join("cursors.redb");
    let vault = Arc::new(
        FsArtifactVault::open(VaultConfig::new(dir.path().join("vault"), 2 * 1024 * 1024))
            .expect("open vault"),
    );

    fs::write(&eve_path, b"").expect("create empty eve.json");
    let cursor_store =
        Arc::new(CursorDedupStore::open(&cursor_path, 1024).expect("open cursor store"));

    let cfg = SuricataConfig {
        transport: SuricataTransport::EveFile(eve_path.clone()),
        source_instance: "suricata-file-01".to_owned(),
        tenant_scope: "corp".to_owned(),
        max_line_bytes: 512,
        poll_interval: Duration::from_millis(25),
    };

    let source = SuricataSource::new(cfg.clone())
        .with_vault(vault.clone())
        .with_cursor_store(cursor_store.clone());
    source.start().await.expect("start EveFile watcher");
    assert!(source.health_status().await.expect("healthy"));

    // 1. Live append of complete alert + dns lines
    {
        let mut f = OpenOptions::new().append(true).open(&eve_path).unwrap();
        writeln!(
            f,
            r#"{{"timestamp":"2026-12-07T18:59:00+0000","flow_id":101,"event_type":"alert","src_ip":"10.0.0.5","src_port":1111,"dest_ip":"198.51.100.2","dest_port":443,"proto":"TCP","alert":{{"gid":1,"signature_id":2001,"rev":1,"severity":2}}}}"#
        )
        .unwrap();
        writeln!(
            f,
            r#"{{"timestamp":"2026-12-07T18:59:01+0000","flow_id":102,"event_type":"dns","src_ip":"10.0.0.5","src_port":1112,"dest_ip":"198.51.100.53","dest_port":53,"proto":"UDP","dns":{{"rrname":"stage1.example.invalid"}}}}"#
        )
        .unwrap();
    }

    let first_batch = poll_until_count(&source, 2, Duration::from_secs(5)).await;
    assert_eq!(
        first_batch.len(),
        2,
        "expected 2 initial live-appended events"
    );
    assert_eq!(first_batch[0].severity, Severity::Medium);
    assert!(first_batch[0].raw_ref.is_some());
    assert!(
        first_batch[1]
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Domain && e.id == "stage1.example.invalid")
    );

    // 2. Partial line without newline must NOT emit until completed
    {
        let mut f = OpenOptions::new().append(true).open(&eve_path).unwrap();
        write!(
            f,
            r#"{{"timestamp":"2026-12-07T18:59:02+0000","flow_id":103,"event_type":"http","src_ip":"10.0.0.5","src_port":1113"#
        )
        .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        source.poll_batch(10).await.unwrap().is_empty(),
        "partial line must not emit before newline"
    );

    {
        let mut f = OpenOptions::new().append(true).open(&eve_path).unwrap();
        writeln!(
            f,
            r#","dest_ip":"203.0.113.8","dest_port":80,"proto":"TCP","http":{{"hostname":"partial.example.invalid"}}}}"#
        )
        .unwrap();
    }
    let partial_completed = poll_until_count(&source, 1, Duration::from_secs(5)).await;
    assert_eq!(partial_completed.len(), 1);
    assert!(
        partial_completed[0]
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Domain && e.id == "partial.example.invalid")
    );

    // 3. Oversized line (> 512 bytes) is rejected while subsequent valid line still processes
    {
        let mut f = OpenOptions::new().append(true).open(&eve_path).unwrap();
        let padding = "a".repeat(600);
        writeln!(
            f,
            r#"{{"timestamp":"2026-12-07T18:59:03+0000","flow_id":104,"event_type":"http","src_ip":"10.0.0.5","src_port":1114,"dest_ip":"203.0.113.8","dest_port":80,"proto":"TCP","http":{{"hostname":"big.example","url":"/{padding}"}}}}"#
        )
        .unwrap();
        writeln!(
            f,
            r#"{{"timestamp":"2026-12-07T18:59:04+0000","flow_id":105,"event_type":"tls","src_ip":"10.0.0.5","src_port":1115,"dest_ip":"203.0.113.8","dest_port":443,"proto":"TCP","tls":{{"sni":"aftercap.example.invalid"}}}}"#
        )
        .unwrap();
    }
    let after_cap = poll_until_count(&source, 1, Duration::from_secs(5)).await;
    assert_eq!(after_cap.len(), 1);
    assert!(source.rejected_line_count() >= 1);
    assert!(
        after_cap[0]
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Domain && e.id == "aftercap.example.invalid")
    );

    // 4. Truncation detection
    {
        let mut f = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&eve_path)
            .unwrap();
        writeln!(
            f,
            r#"{{"timestamp":"2026-12-07T18:59:05+0000","flow_id":106,"event_type":"flow","src_ip":"10.0.0.5","src_port":1116,"dest_ip":"203.0.113.9","dest_port":443,"proto":"TCP"}}"#
        )
        .unwrap();
    }
    let truncated_evt = poll_until_count(&source, 1, Duration::from_secs(5)).await;
    assert_eq!(truncated_evt.len(), 1);
    assert_eq!(
        truncated_evt[0]
            .network_tuple
            .as_ref()
            .and_then(|t| t.flow_id.as_deref()),
        Some("106")
    );

    // 5. Log rotation detection (rename old file, create new eve.json)
    let rotated = dir.path().join("eve.json.1");
    fs::rename(&eve_path, &rotated).unwrap();
    fs::write(
        &eve_path,
        concat!(
            r#"{"timestamp":"2026-12-07T18:59:06+0000","flow_id":107,"event_type":"dns","src_ip":"10.0.0.5","src_port":1117,"dest_ip":"198.51.100.53","dest_port":53,"proto":"UDP","dns":{"rrname":"rotated.example.invalid"}}"#,
            "\n"
        ),
    )
    .unwrap();
    let rotated_evt = poll_until_count(&source, 1, Duration::from_secs(5)).await;
    assert_eq!(rotated_evt.len(), 1);
    assert!(
        rotated_evt[0]
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Domain && e.id == "rotated.example.invalid")
    );

    // 6. Stop, reopen CursorDedupStore, restart new SuricataSource -> resumes at saved cursor without replaying flow_id 107
    source.stop().await;
    drop(source);
    drop(cursor_store);

    let reopened_cursor =
        Arc::new(CursorDedupStore::open(&cursor_path, 1024).expect("reopen cursor"));
    let source2 = SuricataSource::new(cfg)
        .with_vault(vault)
        .with_cursor_store(reopened_cursor);
    source2.start().await.expect("restart SuricataSource");

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        source2.poll_batch(10).await.unwrap().is_empty(),
        "restarted source must not replay already-persisted lines"
    );

    {
        let mut f = OpenOptions::new().append(true).open(&eve_path).unwrap();
        writeln!(
            f,
            r#"{{"timestamp":"2026-12-07T18:59:07+0000","flow_id":108,"event_type":"anomaly","src_ip":"10.0.0.5","src_port":1118,"dest_ip":"203.0.113.10","dest_port":80,"proto":"TCP","anomaly":{{"type":"stream","event":"RETRANSMISSION"}}}}"#
        )
        .unwrap();
    }
    let resumed_evt = poll_until_count(&source2, 1, Duration::from_secs(5)).await;
    assert_eq!(resumed_evt.len(), 1);
    assert_eq!(resumed_evt[0].severity, Severity::Medium);
    assert_eq!(
        resumed_evt[0]
            .network_tuple
            .as_ref()
            .and_then(|t| t.flow_id.as_deref()),
        Some("108")
    );

    source2.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn unix_stream_socket_ingests_newline_and_framed_eve_json() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDirGuard::new("ikshaka-suricata-uds");
    let sock_dir = ShortSocketDirGuard::new("iks");
    let sock_path = sock_dir.path().join("e.sock");
    assert!(
        sock_path.as_os_str().len() < 100,
        "UDS socket path must stay under macOS SUN_LEN (104 bytes)"
    );
    let vault = Arc::new(
        FsArtifactVault::open(VaultConfig::new(dir.path().join("vault"), 1024 * 1024))
            .expect("open vault"),
    );

    let cfg = SuricataConfig {
        transport: SuricataTransport::UnixStream(sock_path.clone()),
        source_instance: "suricata-uds-01".to_owned(),
        tenant_scope: "dmz".to_owned(),
        max_line_bytes: 2048,
        poll_interval: Duration::from_millis(25),
    };
    let source = SuricataSource::new(cfg).with_vault(vault.clone());
    source.start().await.expect("start UnixStream listener");

    let mode = fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "bound UDS EVE socket must enforce 0600 DAC");

    let mut client = tokio::net::UnixStream::connect(&sock_path)
        .await
        .expect("connect to EVE unix_stream socket");

    // 1. Chunked newline-delimited JSON
    let line1 = br#"{"timestamp":"2026-12-07T19:00:00+0000","flow_id":301,"event_type":"alert","src_ip":"10.1.0.2","src_port":1234,"dest_ip":"203.0.113.50","dest_port":443,"proto":"TCP","alert":{"gid":1,"signature_id":30001,"rev":2,"severity":1}}"#;
    client.write_all(&line1[..40]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(15)).await;
    client.write_all(&line1[40..]).await.unwrap();
    client.write_all(b"\n").await.unwrap();

    // 2. Octet-counted framed JSON (`<len> <json>`)
    let line2 = br#"{"timestamp":"2026-12-07T19:00:01+0000","flow_id":302,"event_type":"http","src_ip":"10.1.0.2","src_port":1235,"dest_ip":"203.0.113.51","dest_port":80,"proto":"TCP","http":{"hostname":"uds-framed.example.invalid"}}"#;
    let framed = format!("{} {}\n", line2.len(), std::str::from_utf8(line2).unwrap());
    client.write_all(framed.as_bytes()).await.unwrap();

    // 3. 4-byte BE length-prefixed JSON
    let line3 = br#"{"timestamp":"2026-12-07T19:00:02+0000","flow_id":303,"event_type":"dns","src_ip":"10.1.0.2","src_port":1236,"dest_ip":"198.51.100.53","dest_port":53,"proto":"UDP","dns":{"rrname":"uds-be.example.invalid"}}"#;
    let be_len = u32::try_from(line3.len()).unwrap().to_be_bytes();
    client.write_all(&be_len).await.unwrap();
    client.write_all(line3).await.unwrap();

    // 4. Oversized newline-delimited JSON (> max_line_bytes=2048) rejected without breaking stream
    let huge_pad = "x".repeat(2200);
    let huge_line = format!(
        r#"{{"timestamp":"2026-12-07T19:00:03+0000","flow_id":304,"event_type":"http","src_ip":"10.1.0.2","src_port":1237,"dest_ip":"203.0.113.51","dest_port":80,"proto":"TCP","http":{{"hostname":"too-big.example","url":"/{huge_pad}"}}}}"#
    );
    client.write_all(huge_line.as_bytes()).await.unwrap();
    client.write_all(b"\n").await.unwrap();
    let line4 = br#"{"timestamp":"2026-12-07T19:00:04+0000","flow_id":305,"event_type":"tls","src_ip":"10.1.0.2","src_port":1238,"dest_ip":"203.0.113.52","dest_port":443,"proto":"TCP","tls":{"sni":"uds-after-cap.example.invalid"}}"#;
    client.write_all(line4).await.unwrap();
    client.write_all(b"\n").await.unwrap();
    client.flush().await.unwrap();

    let events = poll_until_count(&source, 4, Duration::from_secs(5)).await;
    assert_eq!(events.len(), 4, "expected 4 valid UDS EVE events");
    assert!(source.rejected_line_count() >= 1);
    assert_eq!(events[0].severity, Severity::High);
    assert!(events[0].raw_ref.is_some());
    assert!(
        events[1]
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Domain && e.id == "uds-framed.example.invalid")
    );
    assert!(
        events[2]
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Domain && e.id == "uds-be.example.invalid")
    );
    assert!(
        events[3]
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Domain && e.id == "uds-after-cap.example.invalid")
    );

    source.stop().await;
}

#[cfg(not(unix))]
#[tokio::test]
async fn unix_stream_and_actuator_return_explicit_unsupported_error_on_non_unix() {
    let cfg = SuricataConfig {
        transport: SuricataTransport::UnixStream(PathBuf::from(r"C:\temp\eve.sock")),
        ..SuricataConfig::default()
    };
    let source = SuricataSource::new(cfg);
    assert!(source.start().await.is_err());

    let act = SuricataSocketContainmentActuator::new(r"C:\temp\suricata-cmd.sock");
    let intent = ContainmentIntent {
        intent_id: Uuid::now_v7(),
        actuator_kind: ActuatorKind::SuricataSocket,
        operation_kind: "suricata.add_hostbit".to_owned(),
        target: "203.0.113.77".to_owned(),
        ttl_secs: Some(300),
        rollback_token: "rb-win-1".to_owned(),
        parameters: BTreeMap::new(),
        ticket_id: None,
    };
    assert!(matches!(
        act.dry_run_healthcheck(&intent).await,
        Err(CoreError::BackendUnavailable(_))
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn suricata_socket_containment_actuator_enforces_policy_and_executes_commands() {
    let sock_dir = ShortSocketDirGuard::new("iks");
    let sock_path = sock_dir.path().join("c.sock");
    assert!(
        sock_path.as_os_str().len() < 100,
        "UDS socket path must stay under macOS SUN_LEN (104 bytes)"
    );
    let listener = tokio::net::UnixListener::bind(&sock_path).expect("bind suricatasc listener");

    let recorded_cmds: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = recorded_cmds.clone();
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();

    let srv_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    let cmds = recorded_clone.clone();
                    tokio::spawn(async move {
                        let (rd, mut wr) = stream.into_split();
                        let mut reader = BufReader::new(rd);
                        let mut line = String::new();
                        while let Ok(n) = reader.read_line(&mut line).await {
                            if n == 0 {
                                break;
                            }
                            if let Ok(val) = serde_json::from_str::<serde_json::Value>(line.trim()) {
                                let command = val.get("command").and_then(|c| c.as_str()).unwrap_or("");
                                cmds.lock().await.push(val.clone());
                                let resp = match command {
                                    "version" => serde_json::json!({"return": "OK", "message": "8.0.8"}),
                                    "add-hostbit" | "remove-hostbit" => serde_json::json!({"return": "OK", "message": "applied"}),
                                    _ => serde_json::json!({"return": "NOK", "message": "unknown command"}),
                                };
                                let mut out = serde_json::to_vec(&resp).unwrap();
                                out.push(b'\n');
                                let _ = wr.write_all(&out).await;
                                let _ = wr.flush().await;
                            }
                            line.clear();
                        }
                    });
                }
            }
        }
    });

    let kill = Arc::new(AtomicKillSwitch::new());
    let gate = Arc::new(PolicyApprovalGate::new(
        SecurityProfile::Strict,
        ProtectedAssets::default(),
        kill.clone(),
    ));
    let coord = ContainmentCoordinator::new(gate.clone(), kill.clone());
    let actuator = SuricataSocketContainmentActuator::new(&sock_path)
        .with_kill_switch(kill.clone())
        .with_approval_gate(gate.clone())
        .with_session_id("sess-sur-1");

    let now = Utc::now();
    let intent = ContainmentIntent {
        intent_id: Uuid::now_v7(),
        actuator_kind: ActuatorKind::SuricataSocket,
        operation_kind: "suricata.add_hostbit".to_owned(),
        target: "203.0.113.77".to_owned(),
        ttl_secs: Some(300),
        rollback_token: "rb-sur-1".to_owned(),
        parameters: BTreeMap::from([("hostbit".to_owned(), "ikshaka_c2_block".to_owned())]),
        ticket_id: None,
    };

    // 1. dry_run_healthcheck sends {"command":"version"}
    let dry_run = actuator
        .dry_run_healthcheck(&intent)
        .await
        .expect("version healthcheck succeeds");
    assert_eq!(dry_run.outcome, ContainmentOutcome::DryRunPassed);
    assert_eq!(dry_run.actuator_kind, ActuatorKind::SuricataSocket);

    // 2. apply without ApprovalTicket fails closed
    assert!(matches!(
        actuator.apply(&intent, None).await,
        Err(CoreError::ApprovalDenied { .. })
    ));

    // 3. apply fails when KillSwitch is tripped even with a valid ticket
    let req = ApprovalRequest::new(
        "suricata.add_hostbit",
        serde_json::json!({
            "ip": "203.0.113.77",
            "ttl_secs": 300,
            "parameters": {"hostbit": "ikshaka_c2_block"}
        }),
        "203.0.113.77",
        "sess-sur-1",
        BlastRadiusTier::LowReversible,
        "remove-hostbit 203.0.113.77",
        SecurityProfile::Strict,
        now,
        now + TimeDelta::minutes(10),
    )
    .unwrap();
    let pre_kill_ticket = gate
        .issue_human_ticket(
            &req,
            ApprovalScope::AllowOnce,
            now + TimeDelta::minutes(5),
            "operator-alice",
        )
        .unwrap();

    kill.trigger(
        KillTriggerSource::HotkeyCtrlShiftK,
        Some("operator-alice".to_owned()),
        "emergency stop".to_owned(),
    );
    assert!(matches!(
        actuator.apply(&intent, Some(&pre_kill_ticket)).await,
        Err(CoreError::KillSwitchActive)
    ));

    // Reset KillSwitch; pre_kill_ticket remains invalidated by gate!
    kill.reset("operator-alice").unwrap();
    assert!(matches!(
        actuator.apply(&intent, Some(&pre_kill_ticket)).await,
        Err(CoreError::ApprovalDenied { .. })
    ));

    // 4. Fresh ticket -> ContainmentCoordinator runs dry_run -> apply -> rollback
    let fresh_ticket = gate
        .issue_human_ticket(
            &req,
            ApprovalScope::AllowOnce,
            now + TimeDelta::minutes(5),
            "operator-alice",
        )
        .unwrap();
    let applied = coord
        .execute_containment(&actuator, &intent, &req, Some(&fresh_ticket))
        .await
        .expect("approved suricatasc apply succeeds");
    assert_eq!(applied.outcome, ContainmentOutcome::Applied);
    assert_eq!(applied.target, "203.0.113.77");

    let rolled_back = coord
        .undo(&actuator, &applied)
        .await
        .expect("rollback removes hostbit");
    assert_eq!(rolled_back.outcome, ContainmentOutcome::RolledBack);

    // 5. AllowOnce ticket replay, tampered ticket, target mismatch & ProtectedAssets fail closed
    assert!(matches!(
        actuator.apply(&intent, Some(&fresh_ticket)).await,
        Err(CoreError::ApprovalDenied { .. })
    ));
    let mut tampered = fresh_ticket.clone();
    tampered.target = "198.51.100.99".to_owned();
    assert!(matches!(
        actuator.apply(&intent, Some(&tampered)).await,
        Err(CoreError::IntegrityMismatch { .. })
    ));
    let mut protected = ProtectedAssets::default();
    protected.add_cidr("203.0.113.0/24").unwrap();
    let protected_act = SuricataSocketContainmentActuator::new(&sock_path)
        .with_kill_switch(kill.clone())
        .with_protected_assets(protected);
    assert!(matches!(
        protected_act.apply(&intent, Some(&fresh_ticket)).await,
        Err(CoreError::PolicyViolation { .. })
    ));

    // 6. Canonical arguments digest binding (unconsumed ticket): mutated ttl_secs and mutated parameters["hostbit"]
    let drift_ticket = gate
        .issue_human_ticket(
            &req,
            ApprovalScope::AllowOnce,
            now + TimeDelta::minutes(5),
            "operator-alice",
        )
        .unwrap();
    let mut bad_ttl_intent = intent.clone();
    bad_ttl_intent.ttl_secs = Some(9_999_999);
    assert!(matches!(
        actuator.apply(&bad_ttl_intent, Some(&drift_ticket)).await,
        Err(CoreError::TicketMismatch { .. })
    ));

    let mut bad_param_intent = intent.clone();
    bad_param_intent
        .parameters
        .insert("hostbit".to_owned(), "evil_hostbit".to_owned());
    assert!(matches!(
        actuator.apply(&bad_param_intent, Some(&drift_ticket)).await,
        Err(CoreError::TicketMismatch { .. })
    ));

    // 7. Attached PolicyApprovalGate checks: gate.revoke_ticket (on cloned ticket), forged autonomous,
    //    AllowScopedSession under Strict, empty session_id, and session_id mismatch
    let revokable_ticket = gate
        .issue_human_ticket(
            &req,
            ApprovalScope::AllowOnce,
            now + TimeDelta::minutes(5),
            "operator-alice",
        )
        .unwrap();
    assert!(!revokable_ticket.revoked);
    gate.revoke_ticket(revokable_ticket.ticket_id)
        .await
        .unwrap();
    assert!(matches!(
        actuator.apply(&intent, Some(&revokable_ticket)).await,
        Err(CoreError::ApprovalDenied { .. })
    ));

    let after_reset = Utc::now();
    let forged_autonomous = ApprovalTicket::issue(
        &req,
        ApprovalScope::AllowOnce,
        after_reset + TimeDelta::minutes(5),
        "policy:autonomous",
        after_reset,
    )
    .unwrap();
    assert!(matches!(
        actuator.apply(&intent, Some(&forged_autonomous)).await,
        Err(CoreError::ApprovalDenied { ref reason }) if reason.contains("forged")
    ));

    let scoped_under_strict = ApprovalTicket::issue(
        &req,
        ApprovalScope::AllowScopedSession { ttl_secs: 60 },
        after_reset + TimeDelta::minutes(5),
        "operator-alice",
        after_reset,
    )
    .unwrap();
    assert!(matches!(
        actuator.apply(&intent, Some(&scoped_under_strict)).await,
        Err(CoreError::PolicyViolation { ref rule, .. }) if rule == "approval.scoped_session_disallowed"
    ));

    let mut empty_sess_req = req.clone();
    empty_sess_req.session_id = "   ".to_owned();
    let empty_sess_ticket = ApprovalTicket::issue(
        &empty_sess_req,
        ApprovalScope::AllowOnce,
        after_reset + TimeDelta::minutes(5),
        "operator-alice",
        after_reset,
    )
    .unwrap();
    assert!(matches!(
        actuator.apply(&intent, Some(&empty_sess_ticket)).await,
        Err(CoreError::TicketMismatch { .. })
    ));

    let other_sess_req = ApprovalRequest::new(
        "suricata.add_hostbit",
        serde_json::json!({
            "ip": "203.0.113.77",
            "ttl_secs": 300,
            "parameters": {"hostbit": "ikshaka_c2_block"}
        }),
        "203.0.113.77",
        "sess-sur-other",
        BlastRadiusTier::LowReversible,
        "remove-hostbit 203.0.113.77",
        SecurityProfile::Strict,
        now,
        now + TimeDelta::minutes(10),
    )
    .unwrap();
    let other_sess_ticket = gate
        .issue_human_ticket(
            &other_sess_req,
            ApprovalScope::AllowOnce,
            now + TimeDelta::minutes(5),
            "operator-alice",
        )
        .unwrap();
    assert!(matches!(
        actuator.apply(&intent, Some(&other_sess_ticket)).await,
        Err(CoreError::TicketMismatch { .. })
    ));

    // 8. Compensating undo/rollback still executes when KillSwitch is tripped (while dry_run blocks)
    let ticket_undo = gate
        .issue_human_ticket(
            &req,
            ApprovalScope::AllowOnce,
            now + TimeDelta::minutes(5),
            "operator-alice",
        )
        .unwrap();
    let applied_for_ks = coord
        .execute_containment(&actuator, &intent, &req, Some(&ticket_undo))
        .await
        .expect("second apply succeeds");
    kill.trigger(
        KillTriggerSource::HotkeyF12,
        Some("operator-alice".to_owned()),
        "halt after apply".to_owned(),
    );
    assert!(matches!(
        actuator.dry_run_healthcheck(&intent).await,
        Err(CoreError::KillSwitchActive)
    ));
    let undone_during_ks = coord
        .undo(&actuator, &applied_for_ks)
        .await
        .expect("undo/rollback must succeed even when KillSwitch is active");
    assert_eq!(undone_during_ks.outcome, ContainmentOutcome::RolledBack);

    let cmds = recorded_cmds.lock().await.clone();
    let names: Vec<&str> = cmds
        .iter()
        .filter_map(|v| v.get("command").and_then(|c| c.as_str()))
        .collect();
    assert_eq!(
        names,
        vec![
            "version",
            "version",
            "add-hostbit",
            "remove-hostbit",
            "version",
            "add-hostbit",
            "remove-hostbit",
        ]
    );
    assert_eq!(cmds[2]["arguments"]["ipaddress"], "203.0.113.77");
    assert_eq!(cmds[2]["arguments"]["hostbit"], "ikshaka_c2_block");
    assert_eq!(cmds[2]["arguments"]["expire"], 300);
    assert_eq!(cmds[3]["arguments"]["ipaddress"], "203.0.113.77");
    assert_eq!(cmds[3]["arguments"]["hostbit"], "ikshaka_c2_block");

    let _ = stop_tx.send(());
    srv_handle.await.unwrap();
}

#[derive(Default)]
struct Resp2StreamState {
    next_seq: u64,
    entries: Vec<(String, Vec<(String, String)>)>,
    groups: HashMap<String, usize>,
    pel: HashSet<String>,
    acked: Vec<String>,
    seen_commands: Vec<String>,
}

async fn read_resp2_command<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<Option<Vec<Vec<u8>>>> {
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        return Ok(None);
    }
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
    if let Some(count_str) = trimmed.strip_prefix('*') {
        let count: usize = count_str
            .parse()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut args = Vec::with_capacity(count);
        for _ in 0..count {
            let mut hdr = String::new();
            if reader.read_line(&mut hdr).await? == 0 {
                return Ok(None);
            }
            let len_str = hdr
                .trim_end_matches(&['\r', '\n'][..])
                .strip_prefix('$')
                .ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "expected bulk string")
                })?;
            let len: usize = len_str
                .parse()
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            let mut buf = vec![0u8; len + 2];
            reader.read_exact(&mut buf).await?;
            buf.truncate(len);
            args.push(buf);
        }
        Ok(Some(args))
    } else {
        let parts = trimmed
            .split_whitespace()
            .map(|s| s.as_bytes().to_vec())
            .collect();
        Ok(Some(parts))
    }
}

fn encode_resp2_bulk(data: &[u8]) -> Vec<u8> {
    let mut out = format!("${}\r\n", data.len()).into_bytes();
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
    out
}

async fn spawn_resp2_stream_server() -> (
    SocketAddr,
    Arc<Mutex<Resp2StreamState>>,
    tokio::sync::oneshot::Sender<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind resp2");
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(Mutex::new(Resp2StreamState::default()));
    let notify = Arc::new(Notify::new());
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();

    let state_clone = state.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    let st = state_clone.clone();
                    let nt = notify.clone();
                    tokio::spawn(async move {
                        let (rd, mut wr) = stream.into_split();
                        let mut reader = BufReader::new(rd);
                        while let Ok(Some(args)) = read_resp2_command(&mut reader).await {
                            if args.is_empty() {
                                continue;
                            }
                            let cmd = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
                            let resp: Vec<u8> = match cmd.as_str() {
                                "PING" => b"+PONG\r\n".to_vec(),
                                "CLIENT" | "AUTH" | "SELECT" | "QUIT" => {
                                    st.lock().await.seen_commands.push(cmd);
                                    b"+OK\r\n".to_vec()
                                }
                                "HELLO" => {
                                    st.lock().await.seen_commands.push(cmd);
                                    let mut r = b"*4\r\n".to_vec();
                                    r.extend_from_slice(&encode_resp2_bulk(b"server"));
                                    r.extend_from_slice(&encode_resp2_bulk(b"redis"));
                                    r.extend_from_slice(&encode_resp2_bulk(b"proto"));
                                    r.extend_from_slice(b":2\r\n");
                                    r
                                }
                                "XADD" => {
                                    // XADD key * field val ...
                                    let mut guard = st.lock().await;
                                    guard.seen_commands.push(cmd);
                                    guard.next_seq += 1;
                                    let id = format!("1700000000{:03}-0", guard.next_seq);
                                    let mut fields = Vec::new();
                                    let mut i = 3;
                                    while i + 1 < args.len() {
                                        fields.push((
                                            String::from_utf8_lossy(&args[i]).into_owned(),
                                            String::from_utf8_lossy(&args[i + 1]).into_owned(),
                                        ));
                                        i += 2;
                                    }
                                    guard.entries.push((id.clone(), fields));
                                    drop(guard);
                                    nt.notify_waiters();
                                    encode_resp2_bulk(id.as_bytes())
                                }
                                "XGROUP" => {
                                    // XGROUP CREATE key group id MKSTREAM
                                    let group = args
                                        .get(3)
                                        .map(|b| String::from_utf8_lossy(b).into_owned())
                                        .unwrap_or_default();
                                    let mut guard = st.lock().await;
                                    guard.seen_commands.push(cmd);
                                    if let std::collections::hash_map::Entry::Vacant(e) =
                                        guard.groups.entry(group)
                                    {
                                        e.insert(0);
                                        b"+OK\r\n".to_vec()
                                    } else {
                                        b"-BUSYGROUP Consumer Group name already exists\r\n".to_vec()
                                    }
                                }
                                "XREADGROUP" => {
                                    // XREADGROUP GROUP grp cons [COUNT n] [BLOCK ms] STREAMS key >
                                    let mut group = String::new();
                                    let mut block_ms: Option<u64> = None;
                                    let mut stream_key = String::new();
                                    let mut stream_id = String::new();
                                    let mut i = 1;
                                    while i < args.len() {
                                        let tok = String::from_utf8_lossy(&args[i]).to_ascii_uppercase();
                                        match tok.as_str() {
                                            "GROUP" if i + 2 < args.len() => {
                                                group = String::from_utf8_lossy(&args[i + 1]).into_owned();
                                                i += 3;
                                            }
                                            "BLOCK" if i + 1 < args.len() => {
                                                block_ms = String::from_utf8_lossy(&args[i + 1]).parse().ok();
                                                i += 2;
                                            }
                                            "COUNT" if i + 1 < args.len() => {
                                                i += 2;
                                            }
                                            "STREAMS" if i + 2 < args.len() => {
                                                stream_key = String::from_utf8_lossy(&args[i + 1]).into_owned();
                                                stream_id = String::from_utf8_lossy(&args[i + 2]).into_owned();
                                                i += 3;
                                            }
                                            _ => i += 1,
                                        }
                                    }
                                    st.lock().await.seen_commands.push(cmd);

                                    let mut batch = Vec::new();
                                    {
                                        let mut guard = st.lock().await;
                                        if stream_id == ">" {
                                            let cursor = *guard.groups.get(&group).unwrap_or(&0);
                                            if cursor < guard.entries.len() {
                                                let taken: Vec<_> = guard.entries[cursor..].to_vec();
                                                let new_cursor = guard.entries.len();
                                                guard.groups.insert(group.clone(), new_cursor);
                                                for (id, _) in &taken {
                                                    guard.pel.insert(id.clone());
                                                }
                                                batch = taken;
                                            }
                                        }
                                    }

                                    if batch.is_empty() && let Some(ms) = block_ms && ms > 0 {
                                        let _ = tokio::time::timeout(
                                            Duration::from_millis(ms.min(250)),
                                            nt.notified(),
                                        )
                                        .await;
                                        let mut guard = st.lock().await;
                                        if stream_id == ">" {
                                            let cursor = *guard.groups.get(&group).unwrap_or(&0);
                                            if cursor < guard.entries.len() {
                                                let taken: Vec<_> = guard.entries[cursor..].to_vec();
                                                let new_cursor = guard.entries.len();
                                                guard.groups.insert(group, new_cursor);
                                                for (id, _) in &taken {
                                                    guard.pel.insert(id.clone());
                                                }
                                                batch = taken;
                                            }
                                        }
                                    }

                                    if batch.is_empty() {
                                        b"*-1\r\n".to_vec()
                                    } else {
                                        let mut out = b"*1\r\n*2\r\n".to_vec();
                                        out.extend_from_slice(&encode_resp2_bulk(stream_key.as_bytes()));
                                        out.extend_from_slice(format!("*{}\r\n", batch.len()).as_bytes());
                                        for (id, fields) in batch {
                                            out.extend_from_slice(b"*2\r\n");
                                            out.extend_from_slice(&encode_resp2_bulk(id.as_bytes()));
                                            out.extend_from_slice(
                                                format!("*{}\r\n", fields.len() * 2).as_bytes(),
                                            );
                                            for (k, v) in fields {
                                                out.extend_from_slice(&encode_resp2_bulk(k.as_bytes()));
                                                out.extend_from_slice(&encode_resp2_bulk(v.as_bytes()));
                                            }
                                        }
                                        out
                                    }
                                }
                                "XACK" => {
                                    // XACK key group id...
                                    let mut guard = st.lock().await;
                                    guard.seen_commands.push(cmd);
                                    let mut acked_count = 0usize;
                                    for raw_id in args.iter().skip(3) {
                                        let id = String::from_utf8_lossy(raw_id).into_owned();
                                        if guard.pel.remove(&id) {
                                            guard.acked.push(id);
                                            acked_count += 1;
                                        }
                                    }
                                    format!(":{acked_count}\r\n").into_bytes()
                                }
                                other => format!("-ERR unknown command '{other}'\r\n").into_bytes(),
                            };
                            if wr.write_all(&resp).await.is_err() {
                                break;
                            }
                            if wr.flush().await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }
        }
    });

    (addr, state, stop_tx)
}

#[tokio::test]
async fn redis_stream_pure_rust_resp2_wire_and_optional_real_redis_server() {
    // Part A: Pure-Rust RESP2 TCP loopback listener speaking HELLO/XGROUP/XREADGROUP/XACK (runs on ALL OS)
    let dir = TempDirGuard::new("ikshaka-suricata-redis");
    let vault = Arc::new(
        FsArtifactVault::open(VaultConfig::new(dir.path().join("vault"), 2 * 1024 * 1024))
            .expect("open vault"),
    );

    let (addr, resp2_state, stop_tx) = spawn_resp2_stream_server().await;
    let url = format!("redis://127.0.0.1:{}", addr.port());

    // Exercise HELLO 2 directly over redis 1.8.3 TCP client
    let producer_client = redis::Client::open(url.as_str()).expect("open redis client");
    let mut producer_con = producer_client
        .get_multiplexed_async_connection()
        .await
        .expect("connect to resp2 listener");
    let hello_val: redis::Value = redis::cmd("HELLO")
        .arg(2)
        .query_async(&mut producer_con)
        .await
        .expect("HELLO 2 wire frame succeeds");
    assert!(!matches!(hello_val, redis::Value::Nil));

    let cfg = SuricataConfig {
        transport: SuricataTransport::RedisStream {
            url: url.clone(),
            stream_key: "suricata-eve".to_owned(),
            group: "ikshaka-consumers".to_owned(),
            consumer: "worker-1".to_owned(),
        },
        source_instance: "suricata-redis-01".to_owned(),
        tenant_scope: "dmz".to_owned(),
        max_line_bytes: 8192,
        poll_interval: Duration::from_millis(30),
    };
    let source = SuricataSource::new(cfg).with_vault(vault.clone());
    source.start().await.expect("start RedisStream source");

    let old_ts = (Utc::now() - TimeDelta::seconds(30))
        .format("%Y-%m-%dT%H:%M:%S+0000")
        .to_string();
    let ev1 = format!(
        r#"{{"timestamp":"{old_ts}","flow_id":701,"event_type":"alert","src_ip":"10.20.0.5","src_port":5555,"dest_ip":"203.0.113.77","dest_port":443,"proto":"TCP","alert":{{"gid":1,"signature_id":77001,"rev":1,"severity":1}}}}"#
    );
    let ev2 = r#"{"timestamp":"2026-12-07T19:00:00+0000","flow_id":702,"event_type":"dns","src_ip":"10.20.0.5","src_port":5556,"dest_ip":"198.51.100.53","dest_port":53,"proto":"UDP","dns":{"rrname":"redis-c2.example.invalid"}}"#;

    let _: String = producer_con
        .xadd("suricata-eve", "*", &[("event", ev1.as_str())])
        .await
        .expect("xadd ev1");
    let _: String = producer_con
        .xadd("suricata-eve", "*", &[("eve", ev2)])
        .await
        .expect("xadd ev2");

    let events = poll_until_count(&source, 2, Duration::from_secs(5)).await;
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].severity, Severity::High);
    assert!(
        events[0]
            .quality_flags
            .contains(&QualityFlag::ClockSkewWarn)
    );
    assert!(events[0].raw_ref.is_some());
    assert!(
        events[1]
            .entities
            .iter()
            .any(|e| e.kind == EntityKind::Domain && e.id == "redis-c2.example.invalid")
    );

    // Wait briefly for XACK confirmation on server
    tokio::time::sleep(Duration::from_millis(50)).await;
    {
        let st = resp2_state.lock().await;
        assert!(st.seen_commands.iter().any(|c| c == "HELLO"));
        assert!(st.seen_commands.iter().any(|c| c == "XGROUP"));
        assert!(st.seen_commands.iter().any(|c| c == "XREADGROUP"));
        assert!(st.seen_commands.iter().any(|c| c == "XACK"));
        assert!(st.pel.is_empty(), "all stream entries must be XACK'd");
        assert_eq!(st.acked.len(), 2);
    }

    source.stop().await;
    let _ = stop_tx.send(());

    // Part B: Real `redis-server` binary test if installed on PATH
    if let Some(redis_bin) = find_binary_on_path(&["redis-server", "redis-server.exe"], &[]) {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("pick free port");
        let port = std_listener.local_addr().unwrap().port();
        drop(std_listener);

        let redis_dir = dir.path().join("redis-data");
        fs::create_dir_all(&redis_dir).unwrap();
        let child = Command::new(&redis_bin)
            .args([
                "--port",
                &port.to_string(),
                "--bind",
                "127.0.0.1",
                "--save",
                "",
                "--appendonly",
                "no",
                "--daemonize",
                "no",
                "--dir",
            ])
            .arg(&redis_dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn real redis-server");
        let _guard = ChildGuard { child };

        let real_url = format!("redis://127.0.0.1:{port}");
        let real_client = redis::Client::open(real_url.as_str()).unwrap();
        let mut real_con = None;
        for _ in 0..40 {
            if let Ok(mut c) = real_client.get_multiplexed_async_connection().await
                && redis::cmd("PING")
                    .query_async::<String>(&mut c)
                    .await
                    .is_ok()
            {
                real_con = Some(c);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut real_con = real_con.expect("real redis-server became ready");

        let real_cfg = SuricataConfig {
            transport: SuricataTransport::RedisStream {
                url: real_url,
                stream_key: "real-suricata-eve".to_owned(),
                group: "real-group".to_owned(),
                consumer: "real-consumer".to_owned(),
            },
            source_instance: "suricata-real-redis".to_owned(),
            tenant_scope: "prod".to_owned(),
            max_line_bytes: 8192,
            poll_interval: Duration::from_millis(30),
        };
        let real_source = SuricataSource::new(real_cfg).with_vault(vault);
        real_source
            .start()
            .await
            .expect("start against real redis-server");

        let _: String = real_con
            .xadd("real-suricata-eve", "*", &[("event", ev2)])
            .await
            .expect("xadd to real redis-server");

        let real_events = poll_until_count(&real_source, 1, Duration::from_secs(5)).await;
        assert_eq!(real_events.len(), 1);
        tokio::time::sleep(Duration::from_millis(60)).await;
        let pending: redis::streams::StreamPendingReply = real_con
            .xpending("real-suricata-eve", "real-group")
            .await
            .expect("xpending check");
        assert_eq!(pending.count(), 0, "real redis-server PEL must be XACK'd");
        real_source.stop().await;
    } else if cfg!(unix) && std::env::var_os("GITHUB_ACTIONS").is_some() {
        panic!("FAIL: redis-server missing on Unix in GITHUB_ACTIONS");
    } else {
        eprintln!("NOT EXECUTED: external redis-server binary absent locally");
    }
}

#[tokio::test]
async fn real_suricata_pcap_replay_or_explicit_not_executed() {
    let pcap_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/pcaps/c2_beacon_dns_http.pcap");
    let packets = read_pcap_file(&pcap_path).expect("read committed c2_beacon_dns_http.pcap");
    assert!(packets.len() >= 4, "pcap fixture must have >= 4 packets");
    for pkt in &packets {
        verify_packet_checksums(&pkt.data).expect("pcap packet checksum valid");
    }

    let suricata_bin = find_binary_on_path(
        &["suricata", "suricata.exe"],
        &[r"C:\Program Files\Suricata\suricata.exe"],
    );

    if let Some(bin) = suricata_bin {
        let dir = TempDirGuard::new("ikshaka-suricata-pcap");
        let yaml_path = dir.path().join("suricata.yaml");
        let rules_path = dir.path().join("test.rules");
        let out_dir = dir.path().join("logs");
        fs::create_dir_all(&out_dir).unwrap();

        let yaml_cfg = r#"%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]"
    EXTERNAL_NET: "!$HOME_NET"
unix-command:
  enabled: no
app-layer:
  protocols:
    http:
      enabled: yes
    dns:
      tcp:
        enabled: yes
      udp:
        enabled: yes
    tls:
      enabled: yes
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert:
            metadata: yes
        - anomaly
        - http
        - dns
        - tls
        - flow
"#;
        let rules = concat!(
            r#"alert tcp any any -> any any (msg:"Ikshaka C2 Beacon Test"; content:"/api/v1/beacon"; metadata:mitre_tactic_id TA0011, mitre_technique_id T1071.001; sid:9000001; rev:1;)"#,
            "\n"
        );
        fs::write(&yaml_path, yaml_cfg).unwrap();
        fs::write(&rules_path, rules).unwrap();

        let output = Command::new(&bin)
            .arg("-c")
            .arg(&yaml_path)
            .arg("-S")
            .arg(&rules_path)
            .arg("-l")
            .arg(&out_dir)
            .arg("-r")
            .arg(&pcap_path)
            .output()
            .expect("execute suricata -r");

        assert!(
            output.status.success(),
            "suricata -r failed ({:?}): stdout={} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        let eve_path = out_dir.join("eve.json");
        assert!(eve_path.is_file(), "suricata -r must emit eve.json");

        let vault = Arc::new(
            FsArtifactVault::open(VaultConfig::new(dir.path().join("vault"), 2 * 1024 * 1024))
                .expect("open vault"),
        );
        let cfg = SuricataConfig {
            transport: SuricataTransport::EveFile(eve_path),
            source_instance: "suricata-pcap-replay".to_owned(),
            tenant_scope: "lab".to_owned(),
            max_line_bytes: 256 * 1024,
            poll_interval: Duration::from_millis(25),
        };
        let source = SuricataSource::new(cfg).with_vault(vault);
        source
            .start()
            .await
            .expect("start EveFile on suricata -r output");

        let events = poll_until_count(&source, 1, Duration::from_secs(5)).await;
        // Drain any remaining lines already generated
        let mut all_events = events;
        loop {
            let more = source.poll_batch(64).await.unwrap();
            if more.is_empty() {
                break;
            }
            all_events.extend(more);
        }
        assert!(
            !all_events.is_empty(),
            "suricata -r must yield > 0 normalized events"
        );
        for env in &all_events {
            assert_eq!(env.source_kind, SourceKind::Suricata);
            env.verify_integrity().expect("integrity valid");
            assert!(env.raw_ref.is_some());
        }
        assert!(
            all_events
                .iter()
                .any(|e| e.entities.iter().any(|ent| ent.kind == EntityKind::Rule)),
            "expected real Suricata alert rule match from c2_beacon_dns_http.pcap"
        );
        assert!(
            all_events
                .iter()
                .any(|e| e.entities.iter().any(|ent| ent.kind == EntityKind::Domain)),
            "expected DNS/HTTP domain entities from c2_beacon_dns_http.pcap"
        );

        source.stop().await;
    } else if std::env::var_os("GITHUB_ACTIONS").is_some() {
        panic!("FAIL: external suricata binary missing in GITHUB_ACTIONS");
    } else {
        eprintln!("NOT EXECUTED: external suricata binary absent locally");
    }
}
