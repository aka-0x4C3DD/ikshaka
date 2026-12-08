use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, TimeDelta, Utc};
use ikshaka_core::{
    ApprovalGate, ApprovalRequest, ApprovalScope, ApprovalTicket, BlastRadiusTier, BoxFuture,
    CoreError, ExtensionManager, ExtensionManifest, ExtensionState, KillSwitch, sha256_hex,
    validate_human_operator_id,
};
use ikshaka_policy::{AtomicKillSwitch, PolicyApprovalGate};
use ikshaka_storage::{AuditPayload, SqliteStore};
use serde::{Deserialize, Serialize};

use crate::ExtensionPreview;
use crate::error::ExtensionError;
use crate::fs_util::{
    PINNED_FILE_MODE, PRIVATE_FILE_MODE, atomic_write_nofollow,
    check_existing_dir_chain_non_symlink, ensure_non_symlink, ensure_private_dir_under,
    hash_regular_files_tree, read_nofollow_bytes_opt, read_nofollow_bytes_or_integrity,
    remove_dir_tree_safe, remove_regular_file_safe, validate_and_init_isolated_root,
};
use crate::scanner::{
    inspect_and_unpack_payload, normalize_archive_rel_path, require_clean_non_empty,
    validate_allowed_domains, validate_manifest_syntax, validate_payload_bounds_and_digest,
    validate_safe_token, validate_static_dependencies,
};

const OPERATION_EXTENSION_INSTALL: &str = "extension.install";
const APPROVAL_TTL_MINUTES: i64 = 10;

/// Operator-facing static analysis report produced prior to off-sandbox quarantine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionPreviewReport {
    pub manifest: ExtensionManifest,
    pub quarantine_dir: PathBuf,
    pub install_dir: PathBuf,
    pub lockfile_verified: bool,
    pub declared_permissions: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub static_warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingVersionRecord {
    extension_id: String,
    version: String,
    updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ActiveVersionRecord {
    extension_id: String,
    active_version: String,
    updated_at: DateTime<Utc>,
}

/// Isolated dynamic extension manager enforcing off-sandbox `O_NOFOLLOW` quarantine,
/// integrity/lockfile/archive inspection, human `AllowOnce` `ApprovalGate` binding,
/// version-pinned read-only installs outside Ikshaka core, hash-chained audit logging,
/// and integrity-checked rollback even while `KillSwitch` is active.
pub struct IsolatedExtensionManager {
    extensions_root: PathBuf,
    quarantine_root: PathBuf,
    installed_root: PathBuf,
    approval_gate: Arc<PolicyApprovalGate>,
    kill_switch: Arc<AtomicKillSwitch>,
    sqlite: Arc<SqliteStore>,
    registry: Mutex<HashMap<String, ExtensionManifest>>,
}

impl IsolatedExtensionManager {
    /// Initializes an isolated extension manager outside every `forbidden_core_roots` entry.
    pub fn new(
        extensions_root: PathBuf,
        forbidden_core_roots: Vec<PathBuf>,
        approval_gate: Arc<PolicyApprovalGate>,
        kill_switch: Arc<AtomicKillSwitch>,
        sqlite: Arc<SqliteStore>,
    ) -> Result<Self, ExtensionError> {
        let root_canon = validate_and_init_isolated_root(&extensions_root, &forbidden_core_roots)?;
        let quarantine_root = root_canon.join("quarantine");
        let installed_root = root_canon.join("installed");

        let manager = Self {
            extensions_root: root_canon,
            quarantine_root,
            installed_root,
            approval_gate,
            kill_switch,
            sqlite,
            registry: Mutex::new(HashMap::new()),
        };
        manager.reload_registry_from_disk()?;
        Ok(manager)
    }

    /// Returns the canonicalized isolated extensions root directory.
    pub fn extensions_root(&self) -> &Path {
        &self.extensions_root
    }

    /// Validates an [`ExtensionPreview`], persists and audits [`ExtensionState::Discovered`].
    pub fn discover(&self, preview: ExtensionPreview) -> Result<ExtensionManifest, ExtensionError> {
        preview.validate()?;
        validate_safe_token("version", &preview.version)?;

        let mut guard = self.lock_registry()?;
        let previous_version = self.resolve_previous_version(&preview.id, &preview.version)?;
        let manifest = preview.into_manifest(ExtensionState::Discovered, previous_version)?;
        self.persist_discovered_and_audit(&mut guard, &manifest)?;
        Ok(manifest)
    }

    /// Validates an [`ExtensionPreview`], checks `allowed_domains` against `EgressPolicyConfig::hybrid_sandbox`,
    /// verifies static dependency pinning, audits [`ExtensionState::Previewed`], and returns a preview report.
    pub fn preview(
        &self,
        preview: ExtensionPreview,
    ) -> Result<ExtensionPreviewReport, ExtensionError> {
        preview.validate()?;
        validate_safe_token("version", &preview.version)?;
        validate_allowed_domains(&preview.allowed_domains)?;
        validate_static_dependencies(&preview.dependencies)?;

        let mut static_warnings = Vec::new();
        let lockfile_verified = preview.lockfile_sha256.is_some();
        if !lockfile_verified {
            static_warnings.push(
                "no lockfile_sha256 declared; archive lockfile digest pinning is unverified"
                    .to_owned(),
            );
        }
        if preview.source_url.is_none() {
            static_warnings
                .push("source_url not declared; offline/local artifact assumed".to_owned());
        }
        if preview.dependencies.is_empty() {
            static_warnings.push("no static dependency list declared in preview".to_owned());
        }
        for perm in &preview.declared_permissions {
            let p_lower = perm.to_ascii_lowercase();
            if p_lower.contains("write") || p_lower.contains("exec") || p_lower.contains('*') {
                static_warnings.push(format!("elevated permission declared: `{perm}`"));
            }
        }

        let quarantine_dir = self
            .quarantine_root
            .join(&preview.id)
            .join(&preview.version);
        let install_dir = self.installed_root.join(&preview.id).join(&preview.version);
        let declared_permissions = preview.declared_permissions.clone();
        let allowed_domains = preview.allowed_domains.clone();

        let mut guard = self.lock_registry()?;
        let previous_version = self.resolve_previous_version(&preview.id, &preview.version)?;
        let manifest = preview.into_manifest(ExtensionState::Previewed, previous_version)?;
        self.persist_discovered_and_audit(&mut guard, &manifest)?;

        Ok(ExtensionPreviewReport {
            manifest,
            quarantine_dir,
            install_dir,
            lockfile_verified,
            declared_permissions,
            allowed_domains,
            static_warnings,
        })
    }

    /// Transitions an inspected extension to [`ExtensionState::ApprovalPending`] and builds
    /// a Rust-grounded `ApprovalRequest` bound to all canonical installation parameters.
    pub fn build_install_approval_request(
        &self,
        extension_id: &str,
        session_id: &str,
    ) -> Result<ApprovalRequest, ExtensionError> {
        validate_safe_token("extension_id", extension_id)?;
        require_clean_non_empty("session_id", session_id)?;

        let mut guard = self.lock_registry()?;
        let mut manifest = self.load_pending_manifest(extension_id)?;
        if !matches!(
            manifest.state,
            ExtensionState::Inspected | ExtensionState::ApprovalPending
        ) {
            return Err(ExtensionError::PolicyViolation {
                rule: "extensions.inspection_required".to_owned(),
                reason: format!(
                    "extension `{extension_id}` must pass inspect() before approval (current state: {:?})",
                    manifest.state
                ),
            });
        }

        if manifest.state != ExtensionState::ApprovalPending {
            manifest.state = ExtensionState::ApprovalPending;
            let manifest_path = self
                .quarantine_version_dir(&manifest.id, &manifest.version)
                .join("manifest.json");
            let json = serde_json::to_vec_pretty(&manifest)
                .map_err(|e| ExtensionError::Core(CoreError::from(e)))?;
            atomic_write_nofollow(&manifest_path, &json, PRIVATE_FILE_MODE)?;
            self.record_manifest_and_audit(&mut guard, &manifest)?;
        }

        build_expected_approval_request(
            &manifest,
            None,
            session_id,
            self.approval_gate.active_profile(),
            Utc::now(),
            Utc::now() + TimeDelta::minutes(APPROVAL_TTL_MINUTES),
        )
        .map_err(ExtensionError::Core)
    }

    /// Returns `(active_version, files_dir)` if `extension_id` currently has an active pinned install.
    pub fn active_install_dir(
        &self,
        extension_id: &str,
    ) -> Result<Option<(String, PathBuf)>, ExtensionError> {
        validate_safe_token("extension_id", extension_id)?;
        let Some(rec) = self.read_active_version_record(extension_id)? else {
            return Ok(None);
        };
        let rel = PathBuf::from(&rec.extension_id)
            .join(&rec.active_version)
            .join("files");
        match check_existing_dir_chain_non_symlink(&self.installed_root, &rel)? {
            Some(files_dir) => Ok(Some((rec.active_version, files_dir))),
            None => Err(ExtensionError::IntegrityMismatch {
                expected: format!("active install directory for `{}`", rec.active_version),
                actual: "missing".to_owned(),
            }),
        }
    }

    /// Returns the latest persisted or staged manifest for `extension_id`, if any.
    pub fn get_manifest(
        &self,
        extension_id: &str,
    ) -> Result<Option<ExtensionManifest>, ExtensionError> {
        validate_safe_token("extension_id", extension_id)?;
        let mut guard = self.lock_registry()?;
        if let Some(m) = self.load_latest_manifest_for_id(extension_id)? {
            guard.insert(extension_id.to_owned(), m.clone());
            return Ok(Some(m));
        }
        Ok(guard.get(extension_id).cloned())
    }

    /// Returns all known extension manifests sorted deterministically by extension ID.
    pub fn list_manifests(&self) -> Result<Vec<ExtensionManifest>, ExtensionError> {
        let mut guard = self.lock_registry()?;
        self.collect_disk_manifests_into(&mut guard)?;
        let mut list: Vec<ExtensionManifest> = guard.values().cloned().collect();
        list.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.version.cmp(&b.version)));
        Ok(list)
    }

    fn quarantine_sync(
        &self,
        mut manifest: ExtensionManifest,
        payload: &[u8],
    ) -> Result<ExtensionManifest, ExtensionError> {
        if self.kill_switch.is_tripped() {
            return Err(ExtensionError::Core(CoreError::KillSwitchActive));
        }

        validate_manifest_syntax(&manifest)?;
        validate_payload_bounds_and_digest(&manifest, payload)?;

        let mut guard = self.lock_registry()?;
        let previous_version = self.resolve_previous_version(&manifest.id, &manifest.version)?;
        manifest.previous_version = previous_version;
        manifest.state = ExtensionState::Quarantined;

        // Clean any older staged version under quarantine/<id>/ so only one pending version exists.
        let id_quar_dir = ensure_private_dir_under(&self.quarantine_root, Path::new(&manifest.id))?;
        self.cleanup_stale_quarantine_versions(&id_quar_dir, &manifest.version)?;
        let _ = remove_regular_file_safe(&id_quar_dir.join("discovered_manifest.json"));

        let ver_dir = ensure_private_dir_under(&id_quar_dir, Path::new(&manifest.version))?;
        atomic_write_nofollow(&ver_dir.join("payload.bin"), payload, PRIVATE_FILE_MODE)?;

        let manifest_bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| ExtensionError::Core(CoreError::from(e)))?;
        atomic_write_nofollow(
            &ver_dir.join("manifest.json"),
            &manifest_bytes,
            PRIVATE_FILE_MODE,
        )?;

        let pending_rec = PendingVersionRecord {
            extension_id: manifest.id.clone(),
            version: manifest.version.clone(),
            updated_at: Utc::now(),
        };
        let pending_bytes = serde_json::to_vec_pretty(&pending_rec)
            .map_err(|e| ExtensionError::Core(CoreError::from(e)))?;
        atomic_write_nofollow(
            &id_quar_dir.join("pending_version.json"),
            &pending_bytes,
            PRIVATE_FILE_MODE,
        )?;

        self.record_manifest_and_audit(&mut guard, &manifest)?;
        Ok(manifest)
    }

    fn inspect_sync(&self, extension_id: &str) -> Result<ExtensionManifest, ExtensionError> {
        validate_safe_token("extension_id", extension_id)?;
        let mut guard = self.lock_registry()?;

        let mut manifest = self.load_pending_manifest(extension_id)?;
        if !matches!(
            manifest.state,
            ExtensionState::Quarantined | ExtensionState::Inspected
        ) {
            return Err(ExtensionError::PolicyViolation {
                rule: "extensions.quarantine_required".to_owned(),
                reason: format!(
                    "extension `{extension_id}` must be quarantined before inspect() (state: {:?})",
                    manifest.state
                ),
            });
        }

        let ver_dir = self.quarantine_version_dir(&manifest.id, &manifest.version);
        let payload_path = ver_dir.join("payload.bin");
        let payload =
            read_nofollow_bytes_opt(&payload_path)?.ok_or_else(|| ExtensionError::NotFound {
                extension_id: extension_id.to_owned(),
            })?;

        let _files = inspect_and_unpack_payload(&manifest, &payload)?;

        manifest.state = ExtensionState::Inspected;
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| ExtensionError::Core(CoreError::from(e)))?;
        atomic_write_nofollow(
            &ver_dir.join("manifest.json"),
            &manifest_bytes,
            PRIVATE_FILE_MODE,
        )?;

        self.record_manifest_and_audit(&mut guard, &manifest)?;
        Ok(manifest)
    }

    async fn install_pinned_impl(
        &self,
        extension_id: &str,
        ticket: &ApprovalTicket,
    ) -> Result<ExtensionManifest, ExtensionError> {
        if self.kill_switch.is_tripped() {
            return Err(ExtensionError::Core(CoreError::KillSwitchActive));
        }
        validate_safe_token("extension_id", extension_id)?;

        // Pre-flight check outside lock so no MutexGuard is held across `.await`.
        let preflight_manifest = {
            let _guard = self.lock_registry()?;
            self.load_pending_manifest(extension_id)?
        };
        let preflight_req = self.validate_install_ticket(&preflight_manifest, ticket)?;
        self.approval_gate
            .verify_ticket(&preflight_req, ticket)
            .await?;

        // Re-acquire lock for atomic TOCTOU verification, ticket consumption, pinning, and audit.
        let mut guard = self.lock_registry()?;
        if self.kill_switch.is_tripped() {
            return Err(ExtensionError::Core(CoreError::KillSwitchActive));
        }

        let mut manifest = self.load_pending_manifest(extension_id)?;
        let expected_req = self.validate_install_ticket(&manifest, ticket)?;

        let ver_dir = self.quarantine_version_dir(&manifest.id, &manifest.version);
        let payload_path = ver_dir.join("payload.bin");
        let payload = read_nofollow_bytes_opt(&payload_path)?.ok_or_else(|| {
            ExtensionError::IntegrityMismatch {
                expected: manifest.artifact_sha256.as_str().to_owned(),
                actual: "missing_quarantine_payload".to_owned(),
            }
        })?;
        let extracted_files = inspect_and_unpack_payload(&manifest, &payload)?;

        if self.kill_switch.is_tripped() {
            return Err(ExtensionError::Core(CoreError::KillSwitchActive));
        }
        self.approval_gate
            .consume_ticket_sync(&expected_req, ticket)?;

        manifest.previous_version =
            self.resolve_previous_version(&manifest.id, &manifest.version)?;
        manifest.state = ExtensionState::InstalledPinned;

        let id_install_dir =
            ensure_private_dir_under(&self.installed_root, Path::new(&manifest.id))?;
        let ver_install_dir = id_install_dir.join(&manifest.version);
        // Clear any prior version files (e.g. re-installing same version) safely before pinning 0o444.
        remove_dir_tree_safe(&ver_install_dir)?;
        ensure_private_dir_under(&id_install_dir, Path::new(&manifest.version))?;
        let files_root = ensure_private_dir_under(&ver_install_dir, Path::new("files"))?;

        let mut pinned_hashes = BTreeMap::new();
        for (rel_path, content) in &extracted_files {
            let rel = slash_rel_to_pathbuf(rel_path);
            if let Some(parent_rel) = rel.parent()
                && !parent_rel.as_os_str().is_empty()
            {
                ensure_private_dir_under(&files_root, parent_rel)?;
            }
            let dest = files_root.join(&rel);
            atomic_write_nofollow(&dest, content, PINNED_FILE_MODE)?;
            pinned_hashes.insert(rel_path.clone(), sha256_hex(content));
        }

        let pinned_bytes = serde_json::to_vec_pretty(&pinned_hashes)
            .map_err(|e| ExtensionError::Core(CoreError::from(e)))?;
        atomic_write_nofollow(
            &ver_install_dir.join("pinned_files_sha256.json"),
            &pinned_bytes,
            PRIVATE_FILE_MODE,
        )?;

        let manifest_bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| ExtensionError::Core(CoreError::from(e)))?;
        atomic_write_nofollow(
            &ver_install_dir.join("manifest.json"),
            &manifest_bytes,
            PRIVATE_FILE_MODE,
        )?;

        let active_rec = ActiveVersionRecord {
            extension_id: manifest.id.clone(),
            active_version: manifest.version.clone(),
            updated_at: Utc::now(),
        };
        let active_bytes = serde_json::to_vec_pretty(&active_rec)
            .map_err(|e| ExtensionError::Core(CoreError::from(e)))?;
        atomic_write_nofollow(
            &id_install_dir.join("active_version.json"),
            &active_bytes,
            PRIVATE_FILE_MODE,
        )?;

        // Purge quarantine for this installed version.
        remove_dir_tree_safe(&ver_dir)?;
        let _ = remove_regular_file_safe(
            &self
                .quarantine_root
                .join(&manifest.id)
                .join("pending_version.json"),
        );

        self.sqlite
            .append_audit_entry(&AuditPayload::ApprovalTicket(ticket.clone()))?;
        self.record_manifest_and_audit(&mut guard, &manifest)?;
        Ok(manifest)
    }

    fn validate_install_ticket(
        &self,
        manifest: &ExtensionManifest,
        ticket: &ApprovalTicket,
    ) -> Result<ApprovalRequest, ExtensionError> {
        if !matches!(
            manifest.state,
            ExtensionState::Inspected | ExtensionState::ApprovalPending
        ) {
            return Err(ExtensionError::PolicyViolation {
                rule: "extensions.inspection_required".to_owned(),
                reason: format!(
                    "extension `{}` must be inspected before install_pinned (state: {:?})",
                    manifest.id, manifest.state
                ),
            });
        }
        if !matches!(ticket.scope, ApprovalScope::AllowOnce) {
            return Err(ExtensionError::PolicyViolation {
                rule: "extensions.allow_once_required".to_owned(),
                reason: "extension installation strictly requires ApprovalScope::AllowOnce"
                    .to_owned(),
            });
        }
        validate_human_operator_id(&ticket.operator_id)?;

        if ticket.artifact_sha256.as_ref() != Some(&manifest.artifact_sha256) {
            return Err(ExtensionError::Core(CoreError::TicketMismatch {
                reason: "ticket artifact_sha256 does not match extension manifest".to_owned(),
            }));
        }

        build_expected_approval_request(
            manifest,
            Some(ticket.request_id),
            &ticket.session_id,
            self.approval_gate.active_profile(),
            ticket.issued_at,
            ticket.expiry_utc,
        )
        .map_err(ExtensionError::Core)
    }

    fn rollback_sync(&self, extension_id: &str) -> Result<ExtensionManifest, ExtensionError> {
        // Note: Rollback is explicitly permitted even when KillSwitch is tripped.
        validate_safe_token("extension_id", extension_id)?;
        let mut guard = self.lock_registry()?;

        let active_rec = self
            .read_active_version_record(extension_id)?
            .ok_or_else(|| ExtensionError::NotFound {
                extension_id: extension_id.to_owned(),
            })?;

        let active_ver_dir = self
            .installed_root
            .join(extension_id)
            .join(&active_rec.active_version);
        let mut current_manifest =
            self.read_manifest_file(&active_ver_dir.join("manifest.json"))?;

        match current_manifest.previous_version.clone() {
            Some(prev_ver) => {
                validate_safe_token("previous_version", &prev_ver)?;
                let prev_ver_dir = self.installed_root.join(extension_id).join(&prev_ver);
                let mut prev_manifest =
                    self.read_manifest_file(&prev_ver_dir.join("manifest.json"))?;
                if prev_manifest.id != extension_id || prev_manifest.version != prev_ver {
                    return Err(ExtensionError::IntegrityMismatch {
                        expected: format!("{extension_id}@{prev_ver}"),
                        actual: format!("{}@{}", prev_manifest.id, prev_manifest.version),
                    });
                }

                self.verify_pinned_version_integrity(&prev_ver_dir)?;

                let id_install_dir = self.installed_root.join(extension_id);
                let next_active = ActiveVersionRecord {
                    extension_id: extension_id.to_owned(),
                    active_version: prev_ver,
                    updated_at: Utc::now(),
                };
                let active_bytes = serde_json::to_vec_pretty(&next_active)
                    .map_err(|e| ExtensionError::Core(CoreError::from(e)))?;
                atomic_write_nofollow(
                    &id_install_dir.join("active_version.json"),
                    &active_bytes,
                    PRIVATE_FILE_MODE,
                )?;

                prev_manifest.state = ExtensionState::RolledBack;
                let prev_manifest_bytes = serde_json::to_vec_pretty(&prev_manifest)
                    .map_err(|e| ExtensionError::Core(CoreError::from(e)))?;
                atomic_write_nofollow(
                    &prev_ver_dir.join("manifest.json"),
                    &prev_manifest_bytes,
                    PRIVATE_FILE_MODE,
                )?;

                self.record_manifest_and_audit(&mut guard, &prev_manifest)?;
                Ok(prev_manifest)
            }
            None => {
                let active_ptr = self
                    .installed_root
                    .join(extension_id)
                    .join("active_version.json");
                remove_regular_file_safe(&active_ptr)?;

                current_manifest.state = ExtensionState::RolledBack;
                let manifest_bytes = serde_json::to_vec_pretty(&current_manifest)
                    .map_err(|e| ExtensionError::Core(CoreError::from(e)))?;
                atomic_write_nofollow(
                    &active_ver_dir.join("manifest.json"),
                    &manifest_bytes,
                    PRIVATE_FILE_MODE,
                )?;

                self.record_manifest_and_audit(&mut guard, &current_manifest)?;
                Ok(current_manifest)
            }
        }
    }

    fn verify_pinned_version_integrity(&self, ver_dir: &Path) -> Result<(), ExtensionError> {
        ensure_non_symlink(ver_dir)?;
        let pinned_path = ver_dir.join("pinned_files_sha256.json");
        let pinned_bytes =
            read_nofollow_bytes_or_integrity(&pinned_path, "pinned_files_sha256.json")?;
        let expected_hashes: BTreeMap<String, String> = serde_json::from_slice(&pinned_bytes)
            .map_err(|_| ExtensionError::IntegrityMismatch {
                expected: "valid pinned_files_sha256.json".to_owned(),
                actual: "corrupt_pinned_manifest".to_owned(),
            })?;

        let files_dir = ver_dir.join("files");
        ensure_non_symlink(&files_dir)?;
        match fs::symlink_metadata(&files_dir) {
            Ok(meta) if meta.file_type().is_dir() => {}
            _ => {
                return Err(ExtensionError::IntegrityMismatch {
                    expected: "pinned files directory".to_owned(),
                    actual: "missing_or_invalid_files_dir".to_owned(),
                });
            }
        }

        for (rel_path, expected_sha) in &expected_hashes {
            let safe_rel = normalize_archive_rel_path(rel_path, false)
                .ok()
                .flatten()
                .ok_or_else(|| ExtensionError::IntegrityMismatch {
                    expected: expected_sha.clone(),
                    actual: format!("unsafe_rel_path:{rel_path}"),
                })?;
            let rel = slash_rel_to_pathbuf(&safe_rel);
            let Some(parent) = rel.parent() else {
                return Err(ExtensionError::IntegrityMismatch {
                    expected: expected_sha.clone(),
                    actual: format!("invalid_rel_path:{safe_rel}"),
                });
            };
            if !parent.as_os_str().is_empty()
                && check_existing_dir_chain_non_symlink(&files_dir, parent)?.is_none()
            {
                return Err(ExtensionError::IntegrityMismatch {
                    expected: expected_sha.clone(),
                    actual: format!("missing_parent_dir:{rel_path}"),
                });
            }
            let file_path = files_dir.join(&rel);
            let actual_bytes = read_nofollow_bytes_or_integrity(&file_path, expected_sha)?;
            let actual_sha = sha256_hex(&actual_bytes);
            if !actual_sha.eq_ignore_ascii_case(expected_sha) {
                return Err(ExtensionError::IntegrityMismatch {
                    expected: expected_sha.clone(),
                    actual: actual_sha,
                });
            }
        }

        let actual_tree = hash_regular_files_tree(&files_dir)?;
        if actual_tree.len() != expected_hashes.len() {
            return Err(ExtensionError::IntegrityMismatch {
                expected: format!("{} pinned files", expected_hashes.len()),
                actual: format!("{} files on disk", actual_tree.len()),
            });
        }
        for (k, actual_sha) in &actual_tree {
            let Some(expected_sha) = expected_hashes.get(k) else {
                return Err(ExtensionError::IntegrityMismatch {
                    expected: "pinned_manifest_only".to_owned(),
                    actual: format!("unexpected_file:{k}"),
                });
            };
            if !actual_sha.eq_ignore_ascii_case(expected_sha) {
                return Err(ExtensionError::IntegrityMismatch {
                    expected: expected_sha.clone(),
                    actual: actual_sha.clone(),
                });
            }
        }
        Ok(())
    }

    fn lock_registry(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, HashMap<String, ExtensionManifest>>, ExtensionError> {
        self.registry.lock().map_err(|_| {
            ExtensionError::Core(CoreError::Internal(
                "extension registry lock poisoned".to_owned(),
            ))
        })
    }

    fn quarantine_version_dir(&self, extension_id: &str, version: &str) -> PathBuf {
        self.quarantine_root.join(extension_id).join(version)
    }

    fn resolve_previous_version(
        &self,
        extension_id: &str,
        new_version: &str,
    ) -> Result<Option<String>, ExtensionError> {
        let Some(active) = self.read_active_version_record(extension_id)? else {
            return Ok(None);
        };
        if active.active_version != new_version {
            return Ok(Some(active.active_version));
        }
        let manifest_path = self
            .installed_root
            .join(extension_id)
            .join(&active.active_version)
            .join("manifest.json");
        match read_nofollow_bytes_opt(&manifest_path)? {
            Some(bytes) => {
                let m: ExtensionManifest = serde_json::from_slice(&bytes)
                    .map_err(|e| ExtensionError::Core(CoreError::from(e)))?;
                Ok(m.previous_version.filter(|pv| pv != new_version))
            }
            None => Ok(None),
        }
    }

    fn read_active_version_record(
        &self,
        extension_id: &str,
    ) -> Result<Option<ActiveVersionRecord>, ExtensionError> {
        if check_existing_dir_chain_non_symlink(&self.installed_root, Path::new(extension_id))?
            .is_none()
        {
            return Ok(None);
        }
        let ptr_path = self
            .installed_root
            .join(extension_id)
            .join("active_version.json");
        let Some(bytes) = read_nofollow_bytes_opt(&ptr_path)? else {
            return Ok(None);
        };
        let rec: ActiveVersionRecord =
            serde_json::from_slice(&bytes).map_err(|e| ExtensionError::Core(CoreError::from(e)))?;
        validate_safe_token("extension_id", &rec.extension_id)?;
        validate_safe_token("active_version", &rec.active_version)?;
        if rec.extension_id != extension_id {
            return Err(ExtensionError::IntegrityMismatch {
                expected: extension_id.to_owned(),
                actual: rec.extension_id,
            });
        }
        Ok(Some(rec))
    }

    fn read_pending_version_record(
        &self,
        extension_id: &str,
    ) -> Result<Option<PendingVersionRecord>, ExtensionError> {
        if check_existing_dir_chain_non_symlink(&self.quarantine_root, Path::new(extension_id))?
            .is_none()
        {
            return Ok(None);
        }
        let ptr_path = self
            .quarantine_root
            .join(extension_id)
            .join("pending_version.json");
        let Some(bytes) = read_nofollow_bytes_opt(&ptr_path)? else {
            return Ok(None);
        };
        let rec: PendingVersionRecord =
            serde_json::from_slice(&bytes).map_err(|e| ExtensionError::Core(CoreError::from(e)))?;
        validate_safe_token("extension_id", &rec.extension_id)?;
        validate_safe_token("version", &rec.version)?;
        if rec.extension_id != extension_id {
            return Err(ExtensionError::IntegrityMismatch {
                expected: extension_id.to_owned(),
                actual: rec.extension_id,
            });
        }
        Ok(Some(rec))
    }

    fn load_pending_manifest(
        &self,
        extension_id: &str,
    ) -> Result<ExtensionManifest, ExtensionError> {
        let Some(pending) = self.read_pending_version_record(extension_id)? else {
            return Err(ExtensionError::NotFound {
                extension_id: extension_id.to_owned(),
            });
        };
        let ver_rel = PathBuf::from(&pending.extension_id).join(&pending.version);
        if check_existing_dir_chain_non_symlink(&self.quarantine_root, &ver_rel)?.is_none() {
            return Err(ExtensionError::NotFound {
                extension_id: extension_id.to_owned(),
            });
        }
        let manifest_path = self.quarantine_root.join(ver_rel).join("manifest.json");
        self.read_manifest_file(&manifest_path)
    }

    fn read_manifest_file(&self, path: &Path) -> Result<ExtensionManifest, ExtensionError> {
        let bytes = read_nofollow_bytes_opt(path)?.ok_or_else(|| ExtensionError::Validation {
            field: "manifest".to_owned(),
            reason: format!("missing manifest file `{}`", path.display()),
        })?;
        let manifest: ExtensionManifest =
            serde_json::from_slice(&bytes).map_err(|e| ExtensionError::Core(CoreError::from(e)))?;
        validate_manifest_syntax(&manifest)?;
        Ok(manifest)
    }

    fn load_latest_manifest_for_id(
        &self,
        extension_id: &str,
    ) -> Result<Option<ExtensionManifest>, ExtensionError> {
        if let Some(pending) = self.read_pending_version_record(extension_id)? {
            let path = self
                .quarantine_version_dir(&pending.extension_id, &pending.version)
                .join("manifest.json");
            if read_nofollow_bytes_opt(&path)?.is_some() {
                return Ok(Some(self.read_manifest_file(&path)?));
            }
        }
        if let Some(active) = self.read_active_version_record(extension_id)? {
            let path = self
                .installed_root
                .join(&active.extension_id)
                .join(&active.active_version)
                .join("manifest.json");
            if read_nofollow_bytes_opt(&path)?.is_some() {
                return Ok(Some(self.read_manifest_file(&path)?));
            }
        }
        let disc_path = self
            .quarantine_root
            .join(extension_id)
            .join("discovered_manifest.json");
        if check_existing_dir_chain_non_symlink(&self.quarantine_root, Path::new(extension_id))?
            .is_some()
            && read_nofollow_bytes_opt(&disc_path)?.is_some()
        {
            return Ok(Some(self.read_manifest_file(&disc_path)?));
        }
        if check_existing_dir_chain_non_symlink(&self.installed_root, Path::new(extension_id))?
            .is_some()
        {
            let mut candidates = Vec::new();
            let id_dir = self.installed_root.join(extension_id);
            for entry in fs::read_dir(&id_dir)? {
                let entry = entry?;
                let p = entry.path();
                let meta = fs::symlink_metadata(&p)?;
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    continue;
                }
                let mp = p.join("manifest.json");
                if read_nofollow_bytes_opt(&mp)?.is_some() {
                    candidates.push(self.read_manifest_file(&mp)?);
                }
            }
            candidates.sort_by(|a, b| a.version.cmp(&b.version));
            if let Some(last) = candidates.pop() {
                return Ok(Some(last));
            }
        }
        Ok(None)
    }

    fn reload_registry_from_disk(&self) -> Result<(), ExtensionError> {
        let mut guard = self.lock_registry()?;
        self.collect_disk_manifests_into(&mut guard)
    }

    fn collect_disk_manifests_into(
        &self,
        map: &mut HashMap<String, ExtensionManifest>,
    ) -> Result<(), ExtensionError> {
        let mut ids = Vec::new();
        for root in [&self.installed_root, &self.quarantine_root] {
            ensure_non_symlink(root)?;
            for entry in fs::read_dir(root)? {
                let entry = entry?;
                let path = entry.path();
                let meta = fs::symlink_metadata(&path)?;
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    continue;
                }
                if let Some(name) = path.file_name().and_then(|n| n.to_str())
                    && !name.starts_with('.')
                    && validate_safe_token("extension_id", name).is_ok()
                {
                    ids.push(name.to_owned());
                }
            }
        }
        ids.sort();
        ids.dedup();
        for id in ids {
            if let Some(m) = self.load_latest_manifest_for_id(&id)? {
                map.insert(id, m);
            }
        }
        Ok(())
    }

    fn cleanup_stale_quarantine_versions(
        &self,
        id_quar_dir: &Path,
        keep_version: &str,
    ) -> Result<(), ExtensionError> {
        for entry in fs::read_dir(id_quar_dir)? {
            let entry = entry?;
            let p = entry.path();
            let meta = fs::symlink_metadata(&p)?;
            if meta.file_type().is_symlink() {
                return Err(ExtensionError::PolicyViolation {
                    rule: "extensions.symlink_rejected".to_owned(),
                    reason: format!("refusing symlink `{}` inside quarantine", p.display()),
                });
            }
            if meta.file_type().is_dir()
                && let Some(name) = p.file_name().and_then(|n| n.to_str())
                && name != keep_version
                && !name.starts_with('.')
            {
                remove_dir_tree_safe(&p)?;
            }
        }
        Ok(())
    }

    fn persist_discovered_and_audit(
        &self,
        guard: &mut HashMap<String, ExtensionManifest>,
        manifest: &ExtensionManifest,
    ) -> Result<(), ExtensionError> {
        let id_quar_dir = ensure_private_dir_under(&self.quarantine_root, Path::new(&manifest.id))?;
        let bytes = serde_json::to_vec_pretty(manifest)
            .map_err(|e| ExtensionError::Core(CoreError::from(e)))?;
        atomic_write_nofollow(
            &id_quar_dir.join("discovered_manifest.json"),
            &bytes,
            PRIVATE_FILE_MODE,
        )?;
        self.record_manifest_and_audit(guard, manifest)
    }

    fn record_manifest_and_audit(
        &self,
        guard: &mut HashMap<String, ExtensionManifest>,
        manifest: &ExtensionManifest,
    ) -> Result<(), ExtensionError> {
        self.sqlite
            .append_audit_entry(&AuditPayload::ExtensionManifest(manifest.clone()))?;
        guard.insert(manifest.id.clone(), manifest.clone());
        Ok(())
    }
}

impl ExtensionManager for IsolatedExtensionManager {
    fn quarantine<'a>(
        &'a self,
        manifest: ExtensionManifest,
        payload: &'a [u8],
    ) -> BoxFuture<'a, Result<ExtensionManifest, CoreError>> {
        Box::pin(async move {
            self.quarantine_sync(manifest, payload)
                .map_err(CoreError::from)
        })
    }

    fn inspect<'a>(
        &'a self,
        extension_id: &'a str,
    ) -> BoxFuture<'a, Result<ExtensionManifest, CoreError>> {
        Box::pin(async move { self.inspect_sync(extension_id).map_err(CoreError::from) })
    }

    fn install_pinned<'a>(
        &'a self,
        extension_id: &'a str,
        ticket: &'a ApprovalTicket,
    ) -> BoxFuture<'a, Result<ExtensionManifest, CoreError>> {
        Box::pin(async move {
            self.install_pinned_impl(extension_id, ticket)
                .await
                .map_err(CoreError::from)
        })
    }

    fn rollback<'a>(
        &'a self,
        extension_id: &'a str,
    ) -> BoxFuture<'a, Result<ExtensionManifest, CoreError>> {
        Box::pin(async move { self.rollback_sync(extension_id).map_err(CoreError::from) })
    }
}

fn slash_rel_to_pathbuf(slash_rel: &str) -> PathBuf {
    let mut pb = PathBuf::new();
    for seg in slash_rel.split('/') {
        if !seg.is_empty() {
            pb.push(seg);
        }
    }
    pb
}

fn canonical_install_args(manifest: &ExtensionManifest) -> serde_json::Value {
    serde_json::json!({
        "extension_id": manifest.id,
        "version": manifest.version,
        "kind": manifest.kind,
        "artifact_sha256": manifest.artifact_sha256,
        "lockfile_sha256": manifest.lockfile_sha256,
        "declared_permissions": manifest.declared_permissions,
        "allowed_domains": manifest.allowed_domains,
    })
}

fn rollback_plan_for(manifest: &ExtensionManifest) -> String {
    match &manifest.previous_version {
        Some(prev) => format!(
            "Rollback extension `{}` from `{}` to pinned version `{prev}`",
            manifest.id, manifest.version
        ),
        None => format!(
            "Disable and unpin extension `{}` version `{}`",
            manifest.id, manifest.version
        ),
    }
}

fn build_expected_approval_request(
    manifest: &ExtensionManifest,
    fixed_request_id: Option<uuid::Uuid>,
    session_id: &str,
    active_profile: ikshaka_core::SecurityProfile,
    requested_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
) -> Result<ApprovalRequest, CoreError> {
    let mut req = ApprovalRequest::new(
        OPERATION_EXTENSION_INSTALL,
        canonical_install_args(manifest),
        &manifest.id,
        session_id,
        BlastRadiusTier::HighImpact,
        rollback_plan_for(manifest),
        active_profile,
        requested_at,
        expires_at,
    )?;
    if let Some(rid) = fixed_request_id {
        req.request_id = rid;
    }
    req.artifact_sha256 = Some(manifest.artifact_sha256.clone());
    Ok(req)
}
