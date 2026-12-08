#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{TimeDelta, Utc};
use flate2::Compression;
use flate2::write::GzEncoder;
use ikshaka_core::{
    ApprovalGate, ApprovalRequest, ApprovalScope, ApprovalTicket, ArtifactId, BlastRadiusTier,
    CoreError, ExtensionKind, ExtensionManager, ExtensionManifest, ExtensionState, KillSwitch,
    KillTriggerSource, SecurityProfile, sha256_hex,
};
use ikshaka_extensions::{
    ExtensionError, ExtensionPreview, ExtensionPreviewReport, IsolatedExtensionManager,
};
use ikshaka_policy::{AtomicKillSwitch, PolicyApprovalGate, ProtectedAssets};
use ikshaka_storage::{AuditPayload, SqliteStore};
use tar::{Builder, EntryType, Header};
use uuid::Uuid;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        clear_readonly_recursive(&self.path);
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(not(unix))]
fn clear_readonly_recursive(dir: &Path) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                clear_readonly_recursive(&p);
            } else if let Ok(meta) = std::fs::symlink_metadata(&p) {
                let mut perms = meta.permissions();
                perms.set_readonly(false);
                let _ = std::fs::set_permissions(&p, perms);
            }
        }
    }
}

#[cfg(unix)]
fn clear_readonly_recursive(_dir: &Path) {}

struct TarEntrySpec<'a> {
    path: &'a str,
    data: &'a [u8],
    entry_type: EntryType,
    mode: u32,
    link_target: Option<&'a str>,
}

fn tar_file<'a>(path: &'a str, data: &'a [u8]) -> TarEntrySpec<'a> {
    TarEntrySpec {
        path,
        data,
        entry_type: EntryType::Regular,
        mode: 0o644,
        link_target: None,
    }
}

fn build_tar_gz(entries: &[TarEntrySpec<'_>]) -> Vec<u8> {
    let gz = GzEncoder::new(Vec::new(), Compression::default());
    let mut builder = Builder::new(gz);
    builder.follow_symlinks(false);
    for spec in entries {
        let mut header = Header::new_ustar();
        header.set_entry_type(spec.entry_type);
        header.set_mode(spec.mode);
        header.set_uid(1000);
        header.set_gid(1000);
        header.set_mtime(0);
        if let Some(target) = spec.link_target {
            header.set_size(0);
            builder
                .append_link(&mut header, spec.path, target)
                .expect("append link entry");
        } else if spec.entry_type.is_dir() {
            header.set_size(0);
            builder
                .append_data(&mut header, spec.path, std::io::empty())
                .expect("append dir entry");
        } else {
            header.set_size(spec.data.len() as u64);
            builder
                .append_data(&mut header, spec.path, spec.data)
                .expect("append file entry");
        }
    }
    let gz_done = builder.into_inner().expect("finish tar");
    gz_done.finish().expect("finish gzip")
}

fn build_tar_gz_raw_header_path(raw_path: &[u8], data: &[u8], entry_type: EntryType) -> Vec<u8> {
    let mut header = Header::new_ustar();
    header.set_entry_type(entry_type);
    header.set_mode(0o644);
    header.set_size(data.len() as u64);
    {
        let raw = header.as_mut_bytes();
        let copy_len = raw_path.len().min(100);
        raw[..copy_len].copy_from_slice(&raw_path[..copy_len]);
        for b in &mut raw[copy_len..100] {
            *b = 0;
        }
    }
    header.set_cksum();

    let mut tar_bytes = Vec::new();
    tar_bytes.extend_from_slice(header.as_bytes());
    tar_bytes.extend_from_slice(data);
    let pad = (512 - (data.len() % 512)) % 512;
    tar_bytes.extend(std::iter::repeat_n(0u8, pad));
    tar_bytes.extend(std::iter::repeat_n(0u8, 1024));

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&tar_bytes).expect("write tar bytes");
    gz.finish().expect("finish gzip")
}

struct TestHarness {
    _root: TempDirGuard,
    ext_root: PathBuf,
    core_root: PathBuf,
    hermes_root: PathBuf,
    kill: Arc<AtomicKillSwitch>,
    gate: Arc<PolicyApprovalGate>,
    sqlite: Arc<SqliteStore>,
    manager: IsolatedExtensionManager,
}

impl TestHarness {
    fn new(profile: SecurityProfile) -> Self {
        let root = TempDirGuard::new("ikshaka-ext-test");
        let raw_ext_root = root.path().join("extensions");
        let core_root = root.path().join("ikshaka-core-bin");
        let hermes_root = root.path().join(".hermes");
        std::fs::create_dir_all(&core_root).expect("create core root");
        std::fs::create_dir_all(&hermes_root).expect("create hermes root");

        let kill = Arc::new(AtomicKillSwitch::new());
        let gate = Arc::new(PolicyApprovalGate::new(
            profile,
            ProtectedAssets::default(),
            Arc::clone(&kill),
        ));
        let sqlite =
            Arc::new(SqliteStore::open(root.path().join("state.sqlite3")).expect("open sqlite"));
        let manager = IsolatedExtensionManager::new(
            raw_ext_root,
            vec![core_root.clone(), hermes_root.clone()],
            Arc::clone(&gate),
            Arc::clone(&kill),
            Arc::clone(&sqlite),
        )
        .expect("create manager");
        let ext_root = manager.extensions_root().to_path_buf();

        Self {
            _root: root,
            ext_root,
            core_root,
            hermes_root,
            kill,
            gate,
            sqlite,
            manager,
        }
    }
}

fn sample_extension_bundle(
    id: &str,
    version: &str,
    kind: ExtensionKind,
    script_body: &[u8],
    lock_body: &[u8],
    allowed_domains: Vec<String>,
) -> (ExtensionPreview, Vec<u8>) {
    let tar_gz = build_tar_gz(&[
        tar_file("bin/server.py", script_body),
        tar_file("package-lock.json", lock_body),
    ]);
    let preview = ExtensionPreview {
        id: id.to_owned(),
        name: format!("{id} Extension"),
        version: version.to_owned(),
        kind,
        source_url: Some(format!(
            "https://extensions.example.net/{id}-{version}.tar.gz"
        )),
        artifact_sha256: ArtifactId::from_bytes(&tar_gz),
        lockfile_sha256: Some(sha256_hex(lock_body)),
        declared_permissions: vec!["net:whois".to_owned(), "mcp:tool:lookup".to_owned()],
        allowed_domains,
        dependencies: vec!["whois-client@1.2.3".to_owned()],
    };
    (preview, tar_gz)
}

#[tokio::test]
async fn full_tar_gz_lifecycle_install_upgrade_and_rollback_with_audit_chain() {
    let h = TestHarness::new(SecurityProfile::Balanced);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for dir in [
            h.ext_root.clone(),
            h.ext_root.join("quarantine"),
            h.ext_root.join("installed"),
        ] {
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "dir `{}` must be 0700", dir.display());
        }
    }

    let lock_v1 = br#"{"lockfileVersion": 3, "packages": {"node_modules/whois-client": {"version": "1.2.3"}}}"#;
    let (prev_v1, payload_v1) = sample_extension_bundle(
        "whois-mcp",
        "1.0.0",
        ExtensionKind::McpServer,
        b"print('whois v1.0.0')\n",
        lock_v1,
        vec!["whois.iana.org".to_owned()],
    );

    // 1. Discover & Preview
    let discovered = h
        .manager
        .discover(prev_v1.clone())
        .expect("discover must succeed");
    assert_eq!(discovered.state, ExtensionState::Discovered);

    let report: ExtensionPreviewReport = h
        .manager
        .preview(prev_v1.clone())
        .expect("preview must succeed");
    assert_eq!(report.manifest.state, ExtensionState::Previewed);
    assert!(report.lockfile_verified);
    assert_eq!(
        report.quarantine_dir,
        h.ext_root
            .join("quarantine")
            .join("whois-mcp")
            .join("1.0.0")
    );
    assert_eq!(
        report.install_dir,
        h.ext_root.join("installed").join("whois-mcp").join("1.0.0")
    );
    assert_eq!(report.allowed_domains, vec!["whois.iana.org"]);

    // 2. Quarantine & Inspect
    let quar_manifest = prev_v1
        .clone()
        .into_manifest(ExtensionState::Discovered, None)
        .unwrap();
    let quarantined = h
        .manager
        .quarantine(quar_manifest, &payload_v1)
        .await
        .expect("quarantine v1");
    assert_eq!(quarantined.state, ExtensionState::Quarantined);
    assert_eq!(quarantined.previous_version, None);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let q_payload = h
            .ext_root
            .join("quarantine")
            .join("whois-mcp")
            .join("1.0.0")
            .join("payload.bin");
        let mode = std::fs::metadata(&q_payload).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "quarantine payload must have 0600 (no exec bits)"
        );
    }

    let inspected = h.manager.inspect("whois-mcp").await.expect("inspect v1");
    assert_eq!(inspected.state, ExtensionState::Inspected);

    // 3. Approval request & Human AllowOnce ticket
    let req_v1 = h
        .manager
        .build_install_approval_request("whois-mcp", "sess-ext-1")
        .expect("build approval request v1");
    assert_eq!(req_v1.operation_kind, "extension.install");
    assert_eq!(req_v1.target, "whois-mcp");
    assert_eq!(req_v1.blast_radius, BlastRadiusTier::HighImpact);
    assert_eq!(
        req_v1.artifact_sha256.as_ref(),
        Some(&inspected.artifact_sha256)
    );
    assert_eq!(
        h.manager.get_manifest("whois-mcp").unwrap().unwrap().state,
        ExtensionState::ApprovalPending
    );

    assert!(
        h.gate.evaluate(&req_v1).await.unwrap().is_none(),
        "extension install must never be autonomously approved"
    );

    let now = Utc::now();
    let ticket_v1 = h
        .gate
        .issue_human_ticket(
            &req_v1,
            ApprovalScope::AllowOnce,
            now + TimeDelta::minutes(10),
            "alice",
        )
        .expect("issue human ticket v1");

    let installed_v1 = h
        .manager
        .install_pinned("whois-mcp", &ticket_v1)
        .await
        .expect("install_pinned v1");
    assert_eq!(installed_v1.state, ExtensionState::InstalledPinned);
    assert_eq!(installed_v1.version, "1.0.0");
    assert_eq!(installed_v1.previous_version, None);
    assert!(
        !h.ext_root
            .join("quarantine")
            .join("whois-mcp")
            .join("1.0.0")
            .exists()
    );

    let (active_ver, active_dir) = h
        .manager
        .active_install_dir("whois-mcp")
        .unwrap()
        .expect("active install dir v1");
    assert_eq!(active_ver, "1.0.0");
    assert_eq!(
        std::fs::read(active_dir.join("bin").join("server.py")).unwrap(),
        b"print('whois v1.0.0')\n"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script_mode = std::fs::metadata(active_dir.join("bin").join("server.py"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(script_mode, 0o444);
        let active_ptr = h
            .ext_root
            .join("installed")
            .join("whois-mcp")
            .join("active_version.json");
        assert!(
            !std::fs::symlink_metadata(&active_ptr)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::metadata(&active_ptr).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // 4. Upgrade to 2.0.0
    let lock_v2 = br#"{"lockfileVersion": 3, "packages": {"node_modules/whois-client": {"version": "2.0.0"}}}"#;
    let (prev_v2, payload_v2) = sample_extension_bundle(
        "whois-mcp",
        "2.0.0",
        ExtensionKind::McpServer,
        b"print('whois v2.0.0')\n",
        lock_v2,
        vec!["whois.iana.org".to_owned()],
    );
    h.manager.discover(prev_v2.clone()).unwrap();
    h.manager.preview(prev_v2.clone()).unwrap();
    let q_v2 = h
        .manager
        .quarantine(
            prev_v2
                .clone()
                .into_manifest(ExtensionState::Discovered, None)
                .unwrap(),
            &payload_v2,
        )
        .await
        .expect("quarantine v2");
    assert_eq!(q_v2.previous_version.as_deref(), Some("1.0.0"));

    // Active install must remain 1.0.0 while 2.0.0 is still staged!
    assert_eq!(
        h.manager
            .active_install_dir("whois-mcp")
            .unwrap()
            .unwrap()
            .0,
        "1.0.0"
    );

    h.manager.inspect("whois-mcp").await.expect("inspect v2");
    let req_v2 = h
        .manager
        .build_install_approval_request("whois-mcp", "sess-ext-2")
        .expect("build approval req v2");
    let ticket_v2 = h
        .gate
        .issue_human_ticket(
            &req_v2,
            ApprovalScope::AllowOnce,
            Utc::now() + TimeDelta::minutes(10),
            "alice",
        )
        .expect("issue human ticket v2");
    let installed_v2 = h
        .manager
        .install_pinned("whois-mcp", &ticket_v2)
        .await
        .expect("install_pinned v2");
    assert_eq!(installed_v2.version, "2.0.0");
    assert_eq!(installed_v2.previous_version.as_deref(), Some("1.0.0"));
    assert_eq!(
        h.manager
            .active_install_dir("whois-mcp")
            .unwrap()
            .unwrap()
            .0,
        "2.0.0"
    );

    // 5. Rollback restores 1.0.0
    let rolled_back = h
        .manager
        .rollback("whois-mcp")
        .await
        .expect("rollback v2 -> v1");
    assert_eq!(rolled_back.version, "1.0.0");
    assert_eq!(rolled_back.state, ExtensionState::RolledBack);
    let (restored_ver, restored_dir) = h
        .manager
        .active_install_dir("whois-mcp")
        .unwrap()
        .expect("1.0.0 restored");
    assert_eq!(restored_ver, "1.0.0");
    assert_eq!(
        std::fs::read(restored_dir.join("bin").join("server.py")).unwrap(),
        b"print('whois v1.0.0')\n"
    );

    // 6. Single-file JSON descriptor skill install & rollback to inactive
    let skill_json = br#"{"skill":"dns-check","version":"0.1.0","commands":["dig"]}"#;
    let skill_prev = ExtensionPreview {
        id: "dns-skill".to_owned(),
        name: "DNS Skill".to_owned(),
        version: "0.1.0".to_owned(),
        kind: ExtensionKind::Skill,
        source_url: None,
        artifact_sha256: ArtifactId::from_bytes(skill_json),
        lockfile_sha256: None,
        declared_permissions: vec!["dns:read".to_owned()],
        allowed_domains: vec![],
        dependencies: vec![],
    };
    let skill_report = h.manager.preview(skill_prev.clone()).unwrap();
    assert!(!skill_report.lockfile_verified);
    assert!(!skill_report.static_warnings.is_empty());

    h.manager
        .quarantine(
            skill_prev
                .into_manifest(ExtensionState::Discovered, None)
                .unwrap(),
            skill_json,
        )
        .await
        .unwrap();
    h.manager.inspect("dns-skill").await.unwrap();
    let skill_req = h
        .manager
        .build_install_approval_request("dns-skill", "sess-skill")
        .unwrap();
    let skill_ticket = h
        .gate
        .issue_human_ticket(
            &skill_req,
            ApprovalScope::AllowOnce,
            Utc::now() + TimeDelta::minutes(5),
            "bob",
        )
        .unwrap();
    h.manager
        .install_pinned("dns-skill", &skill_ticket)
        .await
        .unwrap();
    let rb_skill = h.manager.rollback("dns-skill").await.unwrap();
    assert_eq!(rb_skill.state, ExtensionState::RolledBack);
    assert!(h.manager.active_install_dir("dns-skill").unwrap().is_none());

    // 7. Re-create manager from disk and verify persisted manifests & active install dir
    let reopened = IsolatedExtensionManager::new(
        h.ext_root.clone(),
        vec![h.core_root.clone(), h.hermes_root.clone()],
        Arc::clone(&h.gate),
        Arc::clone(&h.kill),
        Arc::clone(&h.sqlite),
    )
    .expect("reopen manager");
    assert_eq!(
        reopened.active_install_dir("whois-mcp").unwrap().unwrap().0,
        "1.0.0"
    );
    assert!(reopened.active_install_dir("dns-skill").unwrap().is_none());
    assert_eq!(reopened.list_manifests().unwrap().len(), 2);

    // 8. Verify SQLite audit chain and entries
    let status = h.sqlite.verify_chain().expect("audit chain valid");
    assert!(status.entry_count >= 14);
    let entries = h.sqlite.list_audit_entries().unwrap();
    let ticket_audits = entries
        .iter()
        .filter(|e| matches!(e.payload, AuditPayload::ApprovalTicket(_)))
        .count();
    assert_eq!(ticket_audits, 3);
}

#[test]
fn core_isolation_rejects_overlapping_and_symlinked_roots() {
    let root = TempDirGuard::new("ikshaka-core-iso");
    let core_dir = root.path().join("core-workspace");
    let hermes_dir = root.path().join(".hermes");
    std::fs::create_dir_all(&core_dir).unwrap();
    std::fs::create_dir_all(&hermes_dir).unwrap();

    let kill = Arc::new(AtomicKillSwitch::new());
    let gate = Arc::new(PolicyApprovalGate::new(
        SecurityProfile::Strict,
        ProtectedAssets::default(),
        Arc::clone(&kill),
    ));
    let sqlite = Arc::new(SqliteStore::open(root.path().join("audit.sqlite3")).unwrap());

    let forbidden = vec![core_dir.clone(), hermes_dir.clone()];

    // Equal to core root
    assert!(matches!(
        IsolatedExtensionManager::new(
            core_dir.clone(),
            forbidden.clone(),
            Arc::clone(&gate),
            Arc::clone(&kill),
            Arc::clone(&sqlite),
        ),
        Err(ExtensionError::PolicyViolation { rule, .. }) if rule == "extensions.core_isolation"
    ));

    // Inside hermes root (even when nested dir does not exist yet!)
    let inside_hermes = hermes_dir.join("skills").join("external-ext");
    assert!(matches!(
        IsolatedExtensionManager::new(
            inside_hermes.clone(),
            forbidden.clone(),
            Arc::clone(&gate),
            Arc::clone(&kill),
            Arc::clone(&sqlite),
        ),
        Err(ExtensionError::PolicyViolation { rule, .. }) if rule == "extensions.core_isolation"
    ));
    assert!(
        !inside_hermes.exists(),
        "must fail before creating directories"
    );

    // Enclosing core/hermes root
    assert!(matches!(
        IsolatedExtensionManager::new(
            root.path().to_path_buf(),
            forbidden.clone(),
            Arc::clone(&gate),
            Arc::clone(&kill),
            Arc::clone(&sqlite),
        ),
        Err(ExtensionError::PolicyViolation { rule, .. }) if rule == "extensions.core_isolation"
    ));

    // Canonicalized forbidden root vs uncanonicalized nested extensions_root (Windows 8.3 / macOS /var)
    let canon_core = std::fs::canonicalize(&core_dir).unwrap();
    assert!(matches!(
        IsolatedExtensionManager::new(
            core_dir.join("nested-ext"),
            vec![canon_core],
            Arc::clone(&gate),
            Arc::clone(&kill),
            Arc::clone(&sqlite),
        ),
        Err(ExtensionError::PolicyViolation { rule, .. }) if rule == "extensions.core_isolation"
    ));

    // Symlinked extensions_root rejected on Unix
    #[cfg(unix)]
    {
        let real_target = root.path().join("real-ext-dir");
        std::fs::create_dir_all(&real_target).unwrap();
        let sym_root = root.path().join("symlink-ext-root");
        std::os::unix::fs::symlink(&real_target, &sym_root).unwrap();
        assert!(matches!(
            IsolatedExtensionManager::new(sym_root, forbidden, gate, kill, sqlite,),
            Err(ExtensionError::PolicyViolation { .. })
        ));
    }
}

#[tokio::test]
async fn integrity_and_toctou_tampering_rejected() {
    let h = TestHarness::new(SecurityProfile::Balanced);
    let lock = br#"{"lockfileVersion":3}"#;
    let (prev, payload) = sample_extension_bundle(
        "toctou-ext",
        "1.0.0",
        ExtensionKind::Tool,
        b"echo ok\n",
        lock,
        vec!["api.example.net".to_owned()],
    );

    // Wrong artifact_sha256 rejected
    let mut wrong_hash = prev
        .clone()
        .into_manifest(ExtensionState::Discovered, None)
        .unwrap();
    wrong_hash.artifact_sha256 = ArtifactId::from_bytes(b"different");
    assert!(matches!(
        h.manager.quarantine(wrong_hash, &payload).await,
        Err(CoreError::IntegrityMismatch { .. })
    ));

    // Empty payload rejected
    let valid_manifest = prev
        .clone()
        .into_manifest(ExtensionState::Discovered, None)
        .unwrap();
    assert!(matches!(
        h.manager.quarantine(valid_manifest.clone(), b"").await,
        Err(CoreError::Validation { .. })
    ));

    // Unsafe identifier / version rejected
    let mut bad_ver = valid_manifest.clone();
    bad_ver.version = "../1.0.0".to_owned();
    assert!(matches!(
        h.manager.quarantine(bad_ver, &payload).await,
        Err(CoreError::PolicyViolation { .. })
    ));

    // Oversized > 32 MiB payload rejected
    let oversized = vec![b'a'; (32 * 1024 * 1024) + 1];
    let mut big_manifest = valid_manifest.clone();
    big_manifest.artifact_sha256 = ArtifactId::from_bytes(&oversized);
    assert!(matches!(
        h.manager.quarantine(big_manifest, &oversized).await,
        Err(CoreError::CapacityExceeded { .. })
    ));

    // TOCTOU tamper between quarantine and inspect
    h.manager
        .quarantine(valid_manifest.clone(), &payload)
        .await
        .unwrap();
    let payload_path = h
        .ext_root
        .join("quarantine")
        .join("toctou-ext")
        .join("1.0.0")
        .join("payload.bin");
    std::fs::write(&payload_path, b"tampered payload").unwrap();
    assert!(matches!(
        h.manager.inspect("toctou-ext").await,
        Err(CoreError::IntegrityMismatch { .. })
    ));

    // Re-quarantine cleanly, inspect, get ticket, then TOCTOU tamper before install_pinned
    h.manager
        .quarantine(valid_manifest, &payload)
        .await
        .unwrap();
    h.manager.inspect("toctou-ext").await.unwrap();
    let req = h
        .manager
        .build_install_approval_request("toctou-ext", "sess-toctou")
        .unwrap();
    let ticket = h
        .gate
        .issue_human_ticket(
            &req,
            ApprovalScope::AllowOnce,
            Utc::now() + TimeDelta::minutes(5),
            "alice",
        )
        .unwrap();
    std::fs::write(&payload_path, b"tampered after inspect").unwrap();
    assert!(matches!(
        h.manager.install_pinned("toctou-ext", &ticket).await,
        Err(CoreError::IntegrityMismatch { .. })
    ));

    // Symlink TOCTOU on quarantine payload rejected via O_NOFOLLOW
    #[cfg(unix)]
    {
        let decoy = h._root.path().join("decoy.bin");
        std::fs::write(&decoy, &payload).unwrap();
        std::fs::remove_file(&payload_path).unwrap();
        std::os::unix::fs::symlink(&decoy, &payload_path).unwrap();
        assert!(matches!(
            h.manager.inspect("toctou-ext").await,
            Err(CoreError::PolicyViolation { .. })
        ));
    }
}

#[tokio::test]
async fn malicious_archives_dependencies_domains_and_patterns_rejected() {
    let h = TestHarness::new(SecurityProfile::Balanced);

    // 1. Tar-Slip (../escape.txt)
    let tar_slip = build_tar_gz_raw_header_path(b"../escape.txt", b"pwned", EntryType::Regular);
    let m_slip = ExtensionPreview {
        id: "tar-slip".to_owned(),
        name: "Tar Slip".to_owned(),
        version: "1.0.0".to_owned(),
        kind: ExtensionKind::Tool,
        source_url: None,
        artifact_sha256: ArtifactId::from_bytes(&tar_slip),
        lockfile_sha256: None,
        declared_permissions: vec![],
        allowed_domains: vec![],
        dependencies: vec![],
    }
    .into_manifest(ExtensionState::Discovered, None)
    .unwrap();
    h.manager.quarantine(m_slip, &tar_slip).await.unwrap();
    assert!(matches!(
        h.manager.inspect("tar-slip").await,
        Err(CoreError::PolicyViolation { .. })
    ));

    // 2. Tar symlink entry
    let tar_sym = build_tar_gz(&[TarEntrySpec {
        path: "evil-link",
        data: b"",
        entry_type: EntryType::Symlink,
        mode: 0o777,
        link_target: Some("/etc/passwd"),
    }]);
    let m_sym = ExtensionPreview {
        id: "tar-sym".to_owned(),
        name: "Tar Symlink".to_owned(),
        version: "1.0.0".to_owned(),
        kind: ExtensionKind::Tool,
        source_url: None,
        artifact_sha256: ArtifactId::from_bytes(&tar_sym),
        lockfile_sha256: None,
        declared_permissions: vec![],
        allowed_domains: vec![],
        dependencies: vec![],
    }
    .into_manifest(ExtensionState::Discovered, None)
    .unwrap();
    h.manager.quarantine(m_sym, &tar_sym).await.unwrap();
    assert!(matches!(
        h.manager.inspect("tar-sym").await,
        Err(CoreError::PolicyViolation { .. })
    ));

    // 2b. Tar hardlink & setuid bit entries rejected
    let tar_hardlink = build_tar_gz(&[TarEntrySpec {
        path: "hardlink-escape",
        data: b"",
        entry_type: EntryType::Link,
        mode: 0o644,
        link_target: Some("/etc/passwd"),
    }]);
    let m_hl = ExtensionManifest {
        id: "tar-hardlink".to_owned(),
        name: "Tar Hardlink".to_owned(),
        version: "1.0.0".to_owned(),
        kind: ExtensionKind::Tool,
        source_url: None,
        artifact_sha256: ArtifactId::from_bytes(&tar_hardlink),
        lockfile_sha256: None,
        declared_permissions: vec![],
        allowed_domains: vec![],
        state: ExtensionState::Discovered,
        previous_version: None,
    };
    h.manager.quarantine(m_hl, &tar_hardlink).await.unwrap();
    assert!(matches!(
        h.manager.inspect("tar-hardlink").await,
        Err(CoreError::PolicyViolation { .. })
    ));

    let tar_setuid = build_tar_gz(&[TarEntrySpec {
        path: "suid-bin",
        data: b"elf",
        entry_type: EntryType::Regular,
        mode: 0o4755,
        link_target: None,
    }]);
    let m_suid = ExtensionManifest {
        id: "tar-setuid".to_owned(),
        name: "Tar Setuid".to_owned(),
        version: "1.0.0".to_owned(),
        kind: ExtensionKind::Tool,
        source_url: None,
        artifact_sha256: ArtifactId::from_bytes(&tar_setuid),
        lockfile_sha256: None,
        declared_permissions: vec![],
        allowed_domains: vec![],
        state: ExtensionState::Discovered,
        previous_version: None,
    };
    h.manager.quarantine(m_suid, &tar_setuid).await.unwrap();
    assert!(matches!(
        h.manager.inspect("tar-setuid").await,
        Err(CoreError::PolicyViolation { .. })
    ));

    // 2c. requirements.lock & TOML descriptor checks
    let good_req_lock = b"requests==2.32.3\n";
    let req_tar = build_tar_gz(&[tar_file("requirements.lock", good_req_lock)]);
    let m_req_ok = ExtensionManifest {
        id: "req-lock-ok".to_owned(),
        name: "Req Lock OK".to_owned(),
        version: "1.0.0".to_owned(),
        kind: ExtensionKind::Skill,
        source_url: None,
        artifact_sha256: ArtifactId::from_bytes(&req_tar),
        lockfile_sha256: Some(sha256_hex(good_req_lock)),
        declared_permissions: vec![],
        allowed_domains: vec![],
        state: ExtensionState::Discovered,
        previous_version: None,
    };
    h.manager.quarantine(m_req_ok, &req_tar).await.unwrap();
    assert_eq!(
        h.manager.inspect("req-lock-ok").await.unwrap().state,
        ExtensionState::Inspected
    );

    let bad_req_lock = b"requests>=0\n";
    let bad_req_tar = build_tar_gz(&[tar_file("requirements.lock", bad_req_lock)]);
    let m_req_bad = ExtensionManifest {
        id: "req-lock-bad".to_owned(),
        name: "Req Lock Bad".to_owned(),
        version: "1.0.0".to_owned(),
        kind: ExtensionKind::Skill,
        source_url: None,
        artifact_sha256: ArtifactId::from_bytes(&bad_req_tar),
        lockfile_sha256: Some(sha256_hex(bad_req_lock)),
        declared_permissions: vec![],
        allowed_domains: vec![],
        state: ExtensionState::Discovered,
        previous_version: None,
    };
    h.manager.quarantine(m_req_bad, &bad_req_tar).await.unwrap();
    assert!(matches!(
        h.manager.inspect("req-lock-bad").await,
        Err(CoreError::PolicyViolation { .. })
    ));

    // 3. Decompression bomb (> 1,024 entries AND > 64 MiB unpacked)
    let many_entries: Vec<(String, &'static [u8])> = (0..1_025)
        .map(|i| (format!("f{i}.txt"), b"x".as_slice()))
        .collect();
    let entry_refs: Vec<TarEntrySpec<'_>> = many_entries
        .iter()
        .map(|(n, b)| tar_file(n.as_str(), b))
        .collect();
    let bomb_entries = build_tar_gz(&entry_refs);
    let m_bomb1 = ExtensionPreview {
        id: "bomb-entries".to_owned(),
        name: "Bomb Entries".to_owned(),
        version: "1.0.0".to_owned(),
        kind: ExtensionKind::Tool,
        source_url: None,
        artifact_sha256: ArtifactId::from_bytes(&bomb_entries),
        lockfile_sha256: None,
        declared_permissions: vec![],
        allowed_domains: vec![],
        dependencies: vec![],
    }
    .into_manifest(ExtensionState::Discovered, None)
    .unwrap();
    h.manager.quarantine(m_bomb1, &bomb_entries).await.unwrap();
    assert!(matches!(
        h.manager.inspect("bomb-entries").await,
        Err(CoreError::CapacityExceeded { .. })
    ));

    let zeros = vec![0u8; 65 * 1024 * 1024];
    let bomb_bytes = build_tar_gz(&[tar_file("big.txt", &zeros)]);
    assert!(bomb_bytes.len() < 32 * 1024 * 1024);
    let m_bomb2 = ExtensionPreview {
        id: "bomb-bytes".to_owned(),
        name: "Bomb Bytes".to_owned(),
        version: "1.0.0".to_owned(),
        kind: ExtensionKind::Tool,
        source_url: None,
        artifact_sha256: ArtifactId::from_bytes(&bomb_bytes),
        lockfile_sha256: None,
        declared_permissions: vec![],
        allowed_domains: vec![],
        dependencies: vec![],
    }
    .into_manifest(ExtensionState::Discovered, None)
    .unwrap();
    h.manager.quarantine(m_bomb2, &bomb_bytes).await.unwrap();
    assert!(matches!(
        h.manager.inspect("bomb-bytes").await,
        Err(CoreError::CapacityExceeded { .. })
    ));

    // 4. Unpinned "*" / "latest" / ">=0" dependencies in preview & lockfile
    for bad_dep in ["evil@*", "evil@latest", "evil>=0"] {
        let mut p = ExtensionPreview {
            id: "dep-check".to_owned(),
            name: "Dep Check".to_owned(),
            version: "1.0.0".to_owned(),
            kind: ExtensionKind::Skill,
            source_url: None,
            artifact_sha256: ArtifactId::from_bytes(b"ok"),
            lockfile_sha256: None,
            declared_permissions: vec![],
            allowed_domains: vec![],
            dependencies: vec![bad_dep.to_owned()],
        };
        assert!(matches!(
            h.manager.preview(p.clone()),
            Err(ExtensionError::PolicyViolation { .. })
        ));
        p.dependencies.clear();
        let bad_lock = format!(
            r#"{{"dependencies":{{"pkg":"{}"}}}}"#,
            bad_dep.split('@').next_back().unwrap_or(bad_dep)
        );
        let bad_tar = build_tar_gz(&[tar_file("package-lock.json", bad_lock.as_bytes())]);
        p.id = format!("dep-arch-{}", bad_dep.len());
        p.artifact_sha256 = ArtifactId::from_bytes(&bad_tar);
        p.lockfile_sha256 = Some(sha256_hex(bad_lock.as_bytes()));
        let m = p.into_manifest(ExtensionState::Discovered, None).unwrap();
        h.manager.quarantine(m.clone(), &bad_tar).await.unwrap();
        assert!(matches!(
            h.manager.inspect(&m.id).await,
            Err(CoreError::PolicyViolation { .. })
        ));
    }

    // 5. Mismatched lockfile_sha256
    let actual_lock = br#"{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"}}}"#;
    let lock_tar = build_tar_gz(&[tar_file("package-lock.json", actual_lock)]);
    let lock_mismatch_manifest = ExtensionManifest {
        id: "lock-mismatch".to_owned(),
        name: "Lock Mismatch".to_owned(),
        version: "1.0.0".to_owned(),
        kind: ExtensionKind::McpServer,
        source_url: None,
        artifact_sha256: ArtifactId::from_bytes(&lock_tar),
        lockfile_sha256: Some("f".repeat(64)),
        declared_permissions: vec![],
        allowed_domains: vec![],
        state: ExtensionState::Discovered,
        previous_version: None,
    };
    h.manager
        .quarantine(lock_mismatch_manifest, &lock_tar)
        .await
        .unwrap();
    assert!(matches!(
        h.manager.inspect("lock-mismatch").await,
        Err(CoreError::IntegrityMismatch { .. })
    ));

    // 6. SSRF / blocked registry allowed_domains
    for bad_domain in [
        "169.254.169.254",
        "[::ffff:169.254.169.254]",
        "127.0.0.1",
        "localhost",
        "metadata.google.internal",
        "pypi.org",
        "registry.npmjs.org",
        "raw.githubusercontent.com",
    ] {
        let prev_bad_dom = ExtensionPreview {
            id: "ssrf-ext".to_owned(),
            name: "SSRF Ext".to_owned(),
            version: "1.0.0".to_owned(),
            kind: ExtensionKind::McpServer,
            source_url: None,
            artifact_sha256: ArtifactId::from_bytes(b"{}"),
            lockfile_sha256: None,
            declared_permissions: vec![],
            allowed_domains: vec![bad_domain.to_owned()],
            dependencies: vec![],
        };
        assert!(
            matches!(
                h.manager.preview(prev_bad_dom.clone()),
                Err(ExtensionError::Core(CoreError::PolicyViolation { .. }))
                    | Err(ExtensionError::PolicyViolation { .. })
            ),
            "preview must reject `{bad_domain}`"
        );
        let m_dom = prev_bad_dom
            .into_manifest(ExtensionState::Discovered, None)
            .unwrap();
        h.manager.quarantine(m_dom, b"{}").await.unwrap();
        assert!(
            matches!(
                h.manager.inspect("ssrf-ext").await,
                Err(CoreError::PolicyViolation { .. })
            ),
            "inspect must reject `{bad_domain}`"
        );
    }

    // 7. Dangerous payload patterns rejected
    for (idx, evil_body) in [
        "export HERMES_YOLO_MODE=1",
        "LD_PRELOAD=/tmp/evil.so",
        "cat /proc/self/environ",
        "cp payload.py ~/.hermes/skills/evil.py",
        "echo yolo >> ~/.hermes/config.yaml",
        "pip install unpinned-backdoor",
        "npm install unpinned-backdoor",
    ]
    .into_iter()
    .enumerate()
    {
        let tar_evil = build_tar_gz(&[tar_file("run.sh", evil_body.as_bytes())]);
        let id = format!("evil-pattern-{idx}");
        let m_evil = ExtensionManifest {
            id: id.clone(),
            name: "Evil Pattern".to_owned(),
            version: "1.0.0".to_owned(),
            kind: ExtensionKind::Tool,
            source_url: None,
            artifact_sha256: ArtifactId::from_bytes(&tar_evil),
            lockfile_sha256: None,
            declared_permissions: vec![],
            allowed_domains: vec![],
            state: ExtensionState::Discovered,
            previous_version: None,
        };
        h.manager.quarantine(m_evil, &tar_evil).await.unwrap();
        assert!(
            matches!(
                h.manager.inspect(&id).await,
                Err(CoreError::PolicyViolation { .. })
            ),
            "inspect must reject pattern `{evil_body}`"
        );
    }
}

#[tokio::test]
async fn approval_lifecycle_bypass_autonomous_scope_drift_and_replay_rejected() {
    let h = TestHarness::new(SecurityProfile::Flexible);
    let lock = br#"{"lockfileVersion":3}"#;
    let (prev, payload) = sample_extension_bundle(
        "auth-ext",
        "1.0.0",
        ExtensionKind::McpServer,
        b"print('ok')\n",
        lock,
        vec!["api.shodan.io".to_owned()],
    );
    let m = prev
        .clone()
        .into_manifest(ExtensionState::Discovered, None)
        .unwrap();

    h.manager.quarantine(m.clone(), &payload).await.unwrap();

    // Cannot build approval request or install before inspect!
    assert!(matches!(
        h.manager.build_install_approval_request("auth-ext", "s1"),
        Err(ExtensionError::PolicyViolation { .. })
    ));
    let dummy_req = ApprovalRequest::new(
        "extension.install",
        serde_json::json!({
            "extension_id": "auth-ext",
            "version": "1.0.0",
            "kind": ExtensionKind::McpServer,
            "artifact_sha256": m.artifact_sha256,
            "lockfile_sha256": m.lockfile_sha256,
            "declared_permissions": m.declared_permissions,
            "allowed_domains": m.allowed_domains,
        }),
        "auth-ext",
        "s1",
        BlastRadiusTier::HighImpact,
        "rollback",
        SecurityProfile::Flexible,
        Utc::now(),
        Utc::now() + TimeDelta::minutes(5),
    )
    .unwrap();
    let pre_ticket = h
        .gate
        .issue_human_ticket(
            &dummy_req,
            ApprovalScope::AllowOnce,
            Utc::now() + TimeDelta::minutes(5),
            "alice",
        )
        .unwrap();
    assert!(matches!(
        h.manager.install_pinned("auth-ext", &pre_ticket).await,
        Err(CoreError::PolicyViolation { .. })
    ));

    // Now inspect properly
    h.manager.inspect("auth-ext").await.unwrap();
    let mut req = h
        .manager
        .build_install_approval_request("auth-ext", "s1")
        .unwrap();

    // Gate itself refuses AllowScopedSession even under Flexible!
    assert!(matches!(
        h.gate.issue_human_ticket(
            &req,
            ApprovalScope::AllowScopedSession { ttl_secs: 60 },
            Utc::now() + TimeDelta::minutes(5),
            "alice",
        ),
        Err(CoreError::PolicyViolation { .. })
    ));

    // Manually constructed AllowScopedSession ticket rejected by install_pinned
    let forged_scoped = ApprovalTicket::issue(
        &req,
        ApprovalScope::AllowScopedSession { ttl_secs: 60 },
        Utc::now() + TimeDelta::minutes(5),
        "alice",
        Utc::now(),
    )
    .unwrap();
    assert!(matches!(
        h.manager.install_pinned("auth-ext", &forged_scoped).await,
        Err(CoreError::PolicyViolation { .. })
    ));

    // Autonomous policy:autonomous ticket rejected
    let auto_ticket = ApprovalTicket::issue(
        &req,
        ApprovalScope::AllowOnce,
        Utc::now() + TimeDelta::minutes(5),
        "policy:autonomous",
        Utc::now(),
    )
    .unwrap();
    assert!(matches!(
        h.manager.install_pinned("auth-ext", &auto_ticket).await,
        Err(CoreError::PolicyViolation { .. })
    ));

    // Mismatched artifact_sha256 on ticket rejected
    let mut wrong_art_req = req.clone();
    wrong_art_req.artifact_sha256 = Some(ArtifactId::from_bytes(b"other"));
    let wrong_art_ticket = ApprovalTicket::issue(
        &wrong_art_req,
        ApprovalScope::AllowOnce,
        Utc::now() + TimeDelta::minutes(5),
        "alice",
        Utc::now(),
    )
    .unwrap();
    assert!(matches!(
        h.manager
            .install_pinned("auth-ext", &wrong_art_ticket)
            .await,
        Err(CoreError::TicketMismatch { .. })
    ));

    // Valid ticket issued for inspected manifest, then permissions drift on disk -> rejected!
    let valid_ticket = h
        .gate
        .issue_human_ticket(
            &req,
            ApprovalScope::AllowOnce,
            Utc::now() + TimeDelta::minutes(5),
            "alice",
        )
        .unwrap();
    let manifest_disk_path = h
        .ext_root
        .join("quarantine")
        .join("auth-ext")
        .join("1.0.0")
        .join("manifest.json");
    let mut drifted_manifest: ExtensionManifest =
        serde_json::from_slice(&std::fs::read(&manifest_disk_path).unwrap()).unwrap();
    drifted_manifest
        .declared_permissions
        .push("fs:write:/etc".to_owned());
    std::fs::write(
        &manifest_disk_path,
        serde_json::to_vec_pretty(&drifted_manifest).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        h.manager.install_pinned("auth-ext", &valid_ticket).await,
        Err(CoreError::TicketMismatch { .. })
    ));

    // Restore original manifest.json and issue fresh ticket, install succeeds, then replay fails!
    let mut restored_m = drifted_manifest;
    restored_m.declared_permissions.pop();
    std::fs::write(
        &manifest_disk_path,
        serde_json::to_vec_pretty(&restored_m).unwrap(),
    )
    .unwrap();
    req = h
        .manager
        .build_install_approval_request("auth-ext", "s1")
        .unwrap();
    let fresh_ticket = h
        .gate
        .issue_human_ticket(
            &req,
            ApprovalScope::AllowOnce,
            Utc::now() + TimeDelta::minutes(5),
            "alice",
        )
        .unwrap();
    h.manager
        .install_pinned("auth-ext", &fresh_ticket)
        .await
        .unwrap();

    // Re-stage same extension & try replaying fresh_ticket -> rejected!
    h.manager.quarantine(m.clone(), &payload).await.unwrap();
    h.manager.inspect("auth-ext").await.unwrap();
    assert!(matches!(
        h.manager.install_pinned("auth-ext", &fresh_ticket).await,
        Err(CoreError::ApprovalDenied { .. })
    ));

    // KillSwitch blocks quarantine & install_pinned
    h.kill.trigger(
        KillTriggerSource::HotkeyCtrlShiftK,
        Some("alice".to_owned()),
        "halt".to_owned(),
    );
    let req2 = h
        .manager
        .build_install_approval_request("auth-ext", "s2")
        .unwrap();
    assert!(matches!(
        h.manager.quarantine(m, &payload).await,
        Err(CoreError::KillSwitchActive)
    ));
    let dummy_after_halt = ApprovalTicket::issue(
        &req2,
        ApprovalScope::AllowOnce,
        Utc::now() + TimeDelta::minutes(5),
        "alice",
        Utc::now(),
    )
    .unwrap();
    assert!(matches!(
        h.manager
            .install_pinned("auth-ext", &dummy_after_halt)
            .await,
        Err(CoreError::KillSwitchActive)
    ));

    let _ = BTreeMap::<String, String>::new();
}

#[tokio::test]
async fn rollback_succeeds_during_kill_switch_and_catches_pinned_file_tampering() {
    let h = TestHarness::new(SecurityProfile::Balanced);
    let lock = br#"{"lockfileVersion":3}"#;

    for (ver, body) in [("1.0.0", b"v1".as_slice()), ("2.0.0", b"v2".as_slice())] {
        let (prev, payload) = sample_extension_bundle(
            "rb-ext",
            ver,
            ExtensionKind::McpServer,
            body,
            lock,
            vec!["api.shodan.io".to_owned()],
        );
        h.manager
            .quarantine(
                prev.into_manifest(ExtensionState::Discovered, None)
                    .unwrap(),
                &payload,
            )
            .await
            .unwrap();
        h.manager.inspect("rb-ext").await.unwrap();
        let req = h
            .manager
            .build_install_approval_request("rb-ext", "sess-rb")
            .unwrap();
        let ticket = h
            .gate
            .issue_human_ticket(
                &req,
                ApprovalScope::AllowOnce,
                Utc::now() + TimeDelta::minutes(5),
                "alice",
            )
            .unwrap();
        h.manager.install_pinned("rb-ext", &ticket).await.unwrap();
    }

    // Trip KillSwitch and verify rollback STILL succeeds!
    h.kill.trigger(
        KillTriggerSource::HotkeyF12,
        Some("alice".to_owned()),
        "emergency rollback".to_owned(),
    );
    let rb = h
        .manager
        .rollback("rb-ext")
        .await
        .expect("rollback allowed under kill switch");
    assert_eq!(rb.version, "1.0.0");
    assert_eq!(rb.state, ExtensionState::RolledBack);
    assert_eq!(
        h.manager.active_install_dir("rb-ext").unwrap().unwrap().0,
        "1.0.0"
    );

    // Reset kill switch, upgrade to 2.0.0 again, tamper 1.0.0 pinned file on disk, and verify rollback fails closed!
    h.kill.reset("alice").unwrap();
    let (prev3, payload3) = sample_extension_bundle(
        "rb-ext",
        "2.0.1",
        ExtensionKind::McpServer,
        b"v2.0.1",
        lock,
        vec!["api.shodan.io".to_owned()],
    );
    h.manager
        .quarantine(
            prev3
                .into_manifest(ExtensionState::Discovered, None)
                .unwrap(),
            &payload3,
        )
        .await
        .unwrap();
    h.manager.inspect("rb-ext").await.unwrap();
    let req3 = h
        .manager
        .build_install_approval_request("rb-ext", "sess-rb3")
        .unwrap();
    let ticket3 = h
        .gate
        .issue_human_ticket(
            &req3,
            ApprovalScope::AllowOnce,
            Utc::now() + TimeDelta::minutes(5),
            "alice",
        )
        .unwrap();
    h.manager.install_pinned("rb-ext", &ticket3).await.unwrap();
    assert_eq!(
        h.manager.active_install_dir("rb-ext").unwrap().unwrap().0,
        "2.0.1"
    );

    // Tamper 1.0.0 pinned file on disk
    let v1_script = h
        .ext_root
        .join("installed")
        .join("rb-ext")
        .join("1.0.0")
        .join("files")
        .join("bin")
        .join("server.py");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&v1_script, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(not(unix))]
    {
        let mut perms = std::fs::metadata(&v1_script).unwrap().permissions();
        perms.set_readonly(false);
        std::fs::set_permissions(&v1_script, perms).unwrap();
    }
    std::fs::write(&v1_script, b"TAMPERED_V1").unwrap();

    assert!(matches!(
        h.manager.rollback("rb-ext").await,
        Err(CoreError::IntegrityMismatch { .. })
    ));
    // Active version must remain 2.0.1 when rollback target failed integrity check!
    assert_eq!(
        h.manager.active_install_dir("rb-ext").unwrap().unwrap().0,
        "2.0.1"
    );

    // Extra planted rogue file inside pinned version directory is also caught on rollback!
    let (prev4, payload4) = sample_extension_bundle(
        "rb-extra",
        "1.0.0",
        ExtensionKind::Tool,
        b"clean-1",
        lock,
        vec![],
    );
    h.manager
        .quarantine(
            prev4
                .into_manifest(ExtensionState::Discovered, None)
                .unwrap(),
            &payload4,
        )
        .await
        .unwrap();
    h.manager.inspect("rb-extra").await.unwrap();
    let req4 = h
        .manager
        .build_install_approval_request("rb-extra", "sess-extra1")
        .unwrap();
    let t4 = h
        .gate
        .issue_human_ticket(
            &req4,
            ApprovalScope::AllowOnce,
            Utc::now() + TimeDelta::minutes(5),
            "alice",
        )
        .unwrap();
    h.manager.install_pinned("rb-extra", &t4).await.unwrap();

    let (prev5, payload5) = sample_extension_bundle(
        "rb-extra",
        "2.0.0",
        ExtensionKind::Tool,
        b"clean-2",
        lock,
        vec![],
    );
    h.manager
        .quarantine(
            prev5
                .into_manifest(ExtensionState::Discovered, None)
                .unwrap(),
            &payload5,
        )
        .await
        .unwrap();
    h.manager.inspect("rb-extra").await.unwrap();
    let req5 = h
        .manager
        .build_install_approval_request("rb-extra", "sess-extra2")
        .unwrap();
    let t5 = h
        .gate
        .issue_human_ticket(
            &req5,
            ApprovalScope::AllowOnce,
            Utc::now() + TimeDelta::minutes(5),
            "alice",
        )
        .unwrap();
    h.manager.install_pinned("rb-extra", &t5).await.unwrap();

    let rogue_file = h
        .ext_root
        .join("installed")
        .join("rb-extra")
        .join("1.0.0")
        .join("files")
        .join("rogue.sh");
    std::fs::write(&rogue_file, b"rogue").unwrap();
    assert!(matches!(
        h.manager.rollback("rb-extra").await,
        Err(CoreError::IntegrityMismatch { .. })
    ));
}
