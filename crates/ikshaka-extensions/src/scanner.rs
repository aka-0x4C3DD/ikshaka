use std::collections::BTreeMap;
use std::io::{self, Cursor, Read};
use std::path::{Component, Path};

use flate2::read::GzDecoder;
use ikshaka_core::{ArtifactId, CoreError, ExtensionManifest, sha256_hex};
use ikshaka_policy::{EgressPolicyConfig, validate_egress_url};
use tar::{Archive, EntryType};
use url::Url;

use crate::error::ExtensionError;

pub(crate) const MAX_PAYLOAD_BYTES: usize = 32 * 1024 * 1024;
pub(crate) const MAX_ARCHIVE_ENTRIES: usize = 1_024;
pub(crate) const MAX_UNPACKED_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;
const MAX_DECOMPRESSED_STREAM_BYTES: usize = MAX_UNPACKED_ARCHIVE_BYTES + (4 * 1024 * 1024);

const LOCKFILE_NAMES: &[&str] = &[
    "package-lock.json",
    "Cargo.lock",
    "requirements.lock",
    "lockfile.json",
];

/// Validates `[A-Za-z0-9._-]{1,64}` identifiers and versions, rejecting `..`, `/`, `\`, and `.`.
pub(crate) fn validate_safe_token(field: &str, value: &str) -> Result<(), ExtensionError> {
    if value.is_empty()
        || value.len() > 64
        || value == "."
        || value.contains("..")
        || value.contains('/')
        || value.contains('\\')
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ExtensionError::PolicyViolation {
            rule: "extensions.safe_identifier".to_owned(),
            reason: format!("invalid or unsafe {field} `{value}`"),
        });
    }
    Ok(())
}

pub(crate) fn require_clean_non_empty(field: &str, value: &str) -> Result<(), ExtensionError> {
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        return Err(ExtensionError::Validation {
            field: field.to_owned(),
            reason: "must be non-empty and free of control characters".to_owned(),
        });
    }
    Ok(())
}

/// Shared validation for `ExtensionPreview` and `ExtensionManifest` metadata.
pub(crate) fn validate_common_metadata(
    id: &str,
    name: &str,
    version: &str,
    source_url: Option<&str>,
    lockfile_sha256: Option<&str>,
    declared_permissions: &[String],
    allowed_domains: &[String],
) -> Result<(), ExtensionError> {
    validate_safe_token("id", id)?;
    require_clean_non_empty("name", name)?;
    validate_safe_token("version", version)?;

    if let Some(raw_url) = source_url {
        let parsed = Url::parse(raw_url).map_err(|e| ExtensionError::Validation {
            field: "source_url".to_owned(),
            reason: format!("invalid URL: {e}"),
        })?;
        if parsed.scheme() != "https" || parsed.host_str().is_none() {
            return Err(ExtensionError::PolicyViolation {
                rule: "extensions.https_source_required".to_owned(),
                reason: "extension source_url must use https:// with a valid host".to_owned(),
            });
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(ExtensionError::PolicyViolation {
                rule: "extensions.userinfo_disallowed".to_owned(),
                reason: "extension source_url must not contain userinfo".to_owned(),
            });
        }
    }

    if let Some(digest) = lockfile_sha256
        && (digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(ExtensionError::Validation {
            field: "lockfile_sha256".to_owned(),
            reason: "lockfile_sha256 must be a 64-character hex SHA-256 digest".to_owned(),
        });
    }

    for perm in declared_permissions {
        require_clean_non_empty("declared_permissions", perm)?;
    }
    for domain in allowed_domains {
        require_clean_non_empty("allowed_domains", domain)?;
        if domain.chars().any(char::is_whitespace) {
            return Err(ExtensionError::Validation {
                field: "allowed_domains".to_owned(),
                reason: format!("domain `{domain}` must not contain whitespace"),
            });
        }
    }
    Ok(())
}

/// Validates syntax of `ExtensionManifest` metadata prior to quarantine or preview.
pub(crate) fn validate_manifest_syntax(manifest: &ExtensionManifest) -> Result<(), ExtensionError> {
    validate_common_metadata(
        &manifest.id,
        &manifest.name,
        &manifest.version,
        manifest.source_url.as_deref(),
        manifest.lockfile_sha256.as_deref(),
        &manifest.declared_permissions,
        &manifest.allowed_domains,
    )
}

/// Validates every domain allowlist entry against `EgressPolicyConfig::hybrid_sandbox`.
pub(crate) fn validate_allowed_domains(domains: &[String]) -> Result<(), ExtensionError> {
    for domain in domains {
        require_clean_non_empty("allowed_domains", domain)?;
        if domain.chars().any(char::is_whitespace)
            || domain.contains('/')
            || domain.contains('\\')
            || domain.contains('?')
            || domain.contains('#')
            || domain.contains('@')
            || domain.contains('*')
        {
            return Err(ExtensionError::PolicyViolation {
                rule: "extensions.invalid_allowed_domain".to_owned(),
                reason: format!(
                    "allowed domain `{domain}` must be a concrete hostname without paths, credentials, or wildcards"
                ),
            });
        }
        let candidate_url = format!("https://{domain}");
        let policy = EgressPolicyConfig::hybrid_sandbox([domain.as_str()]);
        validate_egress_url(&candidate_url, &policy)?;
    }
    Ok(())
}

/// Validates static dependency pinning for `ExtensionPreview.dependencies`.
pub(crate) fn validate_static_dependencies(deps: &[String]) -> Result<(), ExtensionError> {
    for spec in deps {
        validate_dependency_spec(spec)?;
    }
    Ok(())
}

/// Verifies `payload` size and SHA-256 against `manifest`, unpacks `.tar.gz` or UTF-8
/// single-file descriptor, verifies lockfile digests and pinned dependencies, validates
/// `allowed_domains`, and scans for forbidden exploit/sandbox-escape patterns.
pub(crate) fn inspect_and_unpack_payload(
    manifest: &ExtensionManifest,
    payload: &[u8],
) -> Result<BTreeMap<String, Vec<u8>>, ExtensionError> {
    validate_manifest_syntax(manifest)?;
    validate_payload_bounds_and_digest(manifest, payload)?;
    validate_allowed_domains(&manifest.allowed_domains)?;

    let files = unpack_payload_safe(payload)?;
    verify_lockfiles_and_dependencies(&files, manifest.lockfile_sha256.as_deref())?;
    scan_dangerous_patterns(&files)?;
    Ok(files)
}

pub(crate) fn validate_payload_bounds_and_digest(
    manifest: &ExtensionManifest,
    payload: &[u8],
) -> Result<(), ExtensionError> {
    if payload.is_empty() {
        return Err(ExtensionError::Validation {
            field: "payload".to_owned(),
            reason: "extension payload must not be empty".to_owned(),
        });
    }
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(ExtensionError::Core(CoreError::CapacityExceeded {
            resource: "extension_payload_bytes".to_owned(),
            limit: MAX_PAYLOAD_BYTES,
        }));
    }
    let actual_sha = ArtifactId::from_bytes(payload);
    if actual_sha != manifest.artifact_sha256 {
        return Err(ExtensionError::IntegrityMismatch {
            expected: manifest.artifact_sha256.as_str().to_owned(),
            actual: actual_sha.as_str().to_owned(),
        });
    }
    Ok(())
}

fn unpack_payload_safe(payload: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, ExtensionError> {
    if payload.starts_with(&[0x1f, 0x8b]) {
        unpack_targz_bounded(payload)
    } else {
        let text = std::str::from_utf8(payload).map_err(|_| ExtensionError::Validation {
            field: "payload".to_owned(),
            reason: "extension payload must be a .tar.gz archive or valid UTF-8 JSON/TOML/text descriptor".to_owned(),
        })?;
        let filename = if serde_json::from_str::<serde_json::Value>(text).is_ok() {
            "extension.json"
        } else if toml::from_str::<toml::Value>(text).is_ok() {
            "extension.toml"
        } else {
            "extension.txt"
        };
        let mut map = BTreeMap::new();
        map.insert(filename.to_owned(), payload.to_vec());
        Ok(map)
    }
}

struct BoundedStreamReader<R> {
    inner: R,
    read_bytes: usize,
    limit: usize,
}

impl<R> BoundedStreamReader<R> {
    fn new(inner: R, limit: usize) -> Self {
        Self {
            inner,
            read_bytes: 0,
            limit,
        }
    }
}

impl<R: Read> Read for BoundedStreamReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.limit.saturating_sub(self.read_bytes);
        if remaining == 0 {
            // Probe 1 byte to distinguish exact-limit EOF from decompression overflow.
            let mut probe = [0u8; 1];
            match self.inner.read(&mut probe)? {
                0 => return Ok(0),
                _ => return Err(io::Error::other("decompression_limit_exceeded")),
            }
        }
        let max_len = buf.len().min(remaining);
        let n = self.inner.read(&mut buf[..max_len])?;
        self.read_bytes += n;
        Ok(n)
    }
}

fn unpack_targz_bounded(payload: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, ExtensionError> {
    let gz = GzDecoder::new(Cursor::new(payload));
    let bounded = BoundedStreamReader::new(gz, MAX_DECOMPRESSED_STREAM_BYTES);
    let mut archive = Archive::new(bounded);
    let mut files = BTreeMap::new();
    let mut entry_count = 0usize;
    let mut unpacked_bytes = 0usize;

    let entries = archive.entries().map_err(|e| ExtensionError::Validation {
        field: "payload".to_owned(),
        reason: format!("invalid .tar.gz archive: {e}"),
    })?;

    for entry_res in entries {
        let mut entry = match entry_res {
            Ok(e) => e,
            Err(e) if e.to_string().contains("decompression_limit_exceeded") => {
                return Err(ExtensionError::Core(CoreError::CapacityExceeded {
                    resource: "extension_unpacked_bytes".to_owned(),
                    limit: MAX_UNPACKED_ARCHIVE_BYTES,
                }));
            }
            Err(e) => {
                return Err(ExtensionError::Validation {
                    field: "payload".to_owned(),
                    reason: format!("corrupt tar entry: {e}"),
                });
            }
        };

        entry_count += 1;
        if entry_count > MAX_ARCHIVE_ENTRIES {
            return Err(ExtensionError::Core(CoreError::CapacityExceeded {
                resource: "extension_archive_entries".to_owned(),
                limit: MAX_ARCHIVE_ENTRIES,
            }));
        }

        let entry_type = entry.header().entry_type();
        if matches!(
            entry_type,
            EntryType::Symlink
                | EntryType::Link
                | EntryType::Char
                | EntryType::Block
                | EntryType::Fifo
        ) {
            return Err(ExtensionError::PolicyViolation {
                rule: "extensions.unsafe_archive_entry".to_owned(),
                reason: format!("disallowed tar entry type `{entry_type:?}`"),
            });
        }
        if !matches!(entry_type, EntryType::Regular | EntryType::Directory) {
            return Err(ExtensionError::PolicyViolation {
                rule: "extensions.unsafe_archive_entry".to_owned(),
                reason: format!("unsupported tar entry type `{entry_type:?}`"),
            });
        }
        if entry.header().link_name().ok().flatten().is_some() {
            return Err(ExtensionError::PolicyViolation {
                rule: "extensions.unsafe_archive_entry".to_owned(),
                reason: "tar entry must not carry link target metadata".to_owned(),
            });
        }
        if let Ok(mode) = entry.header().mode()
            && (mode & 0o6000) != 0
        {
            return Err(ExtensionError::PolicyViolation {
                rule: "extensions.setuid_mode_forbidden".to_owned(),
                reason: format!("setuid/setgid archive mode `{mode:o}` is forbidden"),
            });
        }

        let raw_bytes = entry.path_bytes();
        let raw_path = std::str::from_utf8(&raw_bytes).map_err(|_| ExtensionError::Validation {
            field: "archive_entry_path".to_owned(),
            reason: "archive entry path is not valid UTF-8".to_owned(),
        })?;
        let normalized_rel = normalize_archive_rel_path(raw_path, entry_type.is_dir())?;

        if entry_type.is_dir() {
            continue;
        }
        let rel_path = normalized_rel.ok_or_else(|| ExtensionError::PolicyViolation {
            rule: "extensions.unsafe_archive_path".to_owned(),
            reason: format!("regular archive entry has empty relative path `{raw_path}`"),
        })?;

        let declared_size = entry
            .header()
            .size()
            .map_err(|e| ExtensionError::Validation {
                field: "archive_entry_size".to_owned(),
                reason: format!("invalid tar entry size: {e}"),
            })?;
        let remaining = MAX_UNPACKED_ARCHIVE_BYTES.saturating_sub(unpacked_bytes);
        if declared_size > remaining as u64 {
            return Err(ExtensionError::Core(CoreError::CapacityExceeded {
                resource: "extension_unpacked_bytes".to_owned(),
                limit: MAX_UNPACKED_ARCHIVE_BYTES,
            }));
        }

        let mut buf = Vec::with_capacity(usize::try_from(declared_size).unwrap_or(0).min(65_536));
        let mut limited = (&mut entry).take(remaining as u64 + 1);
        if let Err(e) = limited.read_to_end(&mut buf) {
            if e.to_string().contains("decompression_limit_exceeded") {
                return Err(ExtensionError::Core(CoreError::CapacityExceeded {
                    resource: "extension_unpacked_bytes".to_owned(),
                    limit: MAX_UNPACKED_ARCHIVE_BYTES,
                }));
            }
            return Err(ExtensionError::Validation {
                field: "payload".to_owned(),
                reason: format!("failed reading tar entry `{rel_path}`: {e}"),
            });
        }
        if buf.len() > remaining {
            return Err(ExtensionError::Core(CoreError::CapacityExceeded {
                resource: "extension_unpacked_bytes".to_owned(),
                limit: MAX_UNPACKED_ARCHIVE_BYTES,
            }));
        }
        unpacked_bytes += buf.len();

        if files.insert(rel_path.clone(), buf).is_some() {
            return Err(ExtensionError::PolicyViolation {
                rule: "extensions.duplicate_archive_entry".to_owned(),
                reason: format!("duplicate archive entry `{rel_path}`"),
            });
        }
    }

    if files.is_empty() {
        return Err(ExtensionError::Validation {
            field: "payload".to_owned(),
            reason: "archive contains no regular files".to_owned(),
        });
    }
    Ok(files)
}

pub(crate) fn normalize_archive_rel_path(
    raw: &str,
    is_dir: bool,
) -> Result<Option<String>, ExtensionError> {
    if raw.is_empty()
        || raw.contains('\0')
        || raw.starts_with('/')
        || raw.starts_with('\\')
        || raw.contains('\\')
        || raw.contains("..")
        || raw.chars().any(char::is_control)
    {
        return Err(ExtensionError::PolicyViolation {
            rule: "extensions.unsafe_archive_path".to_owned(),
            reason: format!("unsafe archive entry path `{raw}`"),
        });
    }
    if raw.as_bytes().get(1) == Some(&b':') {
        return Err(ExtensionError::PolicyViolation {
            rule: "extensions.unsafe_archive_path".to_owned(),
            reason: format!("drive-prefixed archive entry path `{raw}` is forbidden"),
        });
    }

    let mut segs = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(os) => {
                let s = os.to_string_lossy();
                if s == ".." || s.is_empty() {
                    return Err(ExtensionError::PolicyViolation {
                        rule: "extensions.unsafe_archive_path".to_owned(),
                        reason: format!("unsafe archive segment in `{raw}`"),
                    });
                }
                segs.push(s.into_owned());
            }
            Component::CurDir => {}
            Component::RootDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(ExtensionError::PolicyViolation {
                    rule: "extensions.unsafe_archive_path".to_owned(),
                    reason: format!("non-relative archive entry path `{raw}`"),
                });
            }
        }
    }

    if segs.is_empty() {
        if is_dir {
            return Ok(None);
        }
        return Err(ExtensionError::PolicyViolation {
            rule: "extensions.unsafe_archive_path".to_owned(),
            reason: format!("archive entry path `{raw}` resolved empty"),
        });
    }
    Ok(Some(segs.join("/")))
}

fn verify_lockfiles_and_dependencies(
    files: &BTreeMap<String, Vec<u8>>,
    declared_lockfile_sha256: Option<&str>,
) -> Result<(), ExtensionError> {
    for (rel_path, bytes) in files {
        let fname = Path::new(rel_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");

        if LOCKFILE_NAMES.contains(&fname)
            && let Some(expected) = declared_lockfile_sha256
        {
            let actual = sha256_hex(bytes);
            if !actual.eq_ignore_ascii_case(expected) {
                return Err(ExtensionError::IntegrityMismatch {
                    expected: expected.to_ascii_lowercase(),
                    actual,
                });
            }
        }

        let is_dep_manifest = LOCKFILE_NAMES.contains(&fname)
            || matches!(
                fname,
                "package.json"
                    | "Cargo.toml"
                    | "pyproject.toml"
                    | "extension.json"
                    | "extension.toml"
            );
        if is_dep_manifest {
            let text = std::str::from_utf8(bytes).map_err(|_| ExtensionError::Validation {
                field: rel_path.clone(),
                reason: "dependency manifest/lockfile must be valid UTF-8".to_owned(),
            })?;
            inspect_manifest_dependencies(fname, text)?;
        }
    }
    Ok(())
}

fn inspect_manifest_dependencies(filename: &str, text: &str) -> Result<(), ExtensionError> {
    if filename == "requirements.lock" {
        for raw_line in text.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty()
                || line.starts_with('-')
                || line.starts_with("--")
                || line.starts_with("\\")
            {
                continue;
            }
            let cleaned = line
                .split(';')
                .next()
                .unwrap_or("")
                .split("--hash")
                .next()
                .unwrap_or("")
                .trim()
                .trim_end_matches('\\')
                .trim();
            if !cleaned.is_empty() {
                validate_dependency_spec(cleaned)?;
            }
        }
        return Ok(());
    }

    if filename.ends_with(".json") {
        let val: serde_json::Value =
            serde_json::from_str(text).map_err(|e| ExtensionError::Validation {
                field: filename.to_owned(),
                reason: format!("invalid JSON manifest/lockfile: {e}"),
            })?;
        return check_json_deps(&val);
    }

    if filename.ends_with(".toml") {
        let val: toml::Value = toml::from_str(text).map_err(|e| ExtensionError::Validation {
            field: filename.to_owned(),
            reason: format!("invalid TOML manifest/lockfile: {e}"),
        })?;
        return check_toml_deps(&val);
    }
    Ok(())
}

fn check_json_deps(val: &serde_json::Value) -> Result<(), ExtensionError> {
    let Some(obj) = val.as_object() else {
        return Ok(());
    };
    for key in [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ] {
        if let Some(dep_val) = obj.get(key) {
            match dep_val {
                serde_json::Value::Array(arr) => {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            validate_dependency_spec(s)?;
                        } else if let Some(v) = item.get("version").and_then(|x| x.as_str()) {
                            validate_pinned_version(v)?;
                        }
                    }
                }
                serde_json::Value::Object(map) => {
                    for (pkg, v) in map {
                        if let Some(ver_str) = v.as_str() {
                            validate_pinned_version(ver_str)?;
                        } else if let Some(inner) = v.as_object() {
                            if let Some(ver_str) = inner.get("version").and_then(|x| x.as_str()) {
                                validate_pinned_version(ver_str)?;
                            }
                            check_json_deps(v)?;
                        } else {
                            return Err(ExtensionError::PolicyViolation {
                                rule: "extensions.unpinned_dependency".to_owned(),
                                reason: format!("dependency `{pkg}` lacks pinned string version"),
                            });
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(serde_json::Value::Object(pkgs)) = obj.get("packages") {
        for v in pkgs.values() {
            if let Some(ver) = v.get("version").and_then(|x| x.as_str()) {
                validate_pinned_version(ver)?;
            }
            check_json_deps(v)?;
        }
    }
    Ok(())
}

fn check_toml_deps(val: &toml::Value) -> Result<(), ExtensionError> {
    let Some(table) = val.as_table() else {
        return Ok(());
    };
    if let Some(deps) = table.get("dependencies") {
        match deps {
            toml::Value::Array(arr) => {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        validate_dependency_spec(s)?;
                    }
                }
            }
            toml::Value::Table(map) => {
                for (pkg, v) in map {
                    match v {
                        toml::Value::String(ver) => validate_pinned_version(ver)?,
                        toml::Value::Table(inner) => {
                            if let Some(ver) = inner.get("version").and_then(|x| x.as_str()) {
                                validate_pinned_version(ver)?;
                            } else {
                                return Err(ExtensionError::PolicyViolation {
                                    rule: "extensions.unpinned_dependency".to_owned(),
                                    reason: format!("dependency `{pkg}` missing pinned version"),
                                });
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(toml::Value::Array(pkgs)) = table.get("package") {
        for pkg in pkgs {
            if let Some(ver) = pkg.get("version").and_then(|v| v.as_str()) {
                validate_pinned_version(ver)?;
            }
            check_toml_deps(pkg)?;
        }
    }
    Ok(())
}

fn validate_dependency_spec(spec: &str) -> Result<(), ExtensionError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(ExtensionError::Validation {
            field: "dependencies".to_owned(),
            reason: "dependency entry must not be empty".to_owned(),
        });
    }
    for op in [">=", "<=", "~=", ">", "<"] {
        if trimmed.contains(op) {
            return Err(ExtensionError::PolicyViolation {
                rule: "extensions.unpinned_dependency".to_owned(),
                reason: format!("floating range `{trimmed}` is forbidden; exact pin required"),
            });
        }
    }

    let version_part = if let Some((_, ver)) = trimmed.split_once("==") {
        ver
    } else if let Some((_, ver)) = trimmed.split_once('=') {
        ver
    } else if let Some(idx) = trimmed.rfind('@')
        && idx > 0
    {
        &trimmed[idx + 1..]
    } else if let Some((_, ver)) = trimmed.split_once(char::is_whitespace) {
        ver
    } else {
        return Err(ExtensionError::PolicyViolation {
            rule: "extensions.unpinned_dependency".to_owned(),
            reason: format!("dependency `{trimmed}` must specify a pinned version"),
        });
    };

    validate_pinned_version(version_part)
}

fn validate_pinned_version(raw: &str) -> Result<(), ExtensionError> {
    let ver = raw.trim();
    let lower = ver.to_ascii_lowercase();
    if ver.is_empty()
        || lower == "*"
        || lower == "latest"
        || lower == "next"
        || lower == "canary"
        || lower == "x"
        || lower.contains('*')
        || lower.contains("latest")
        || lower.contains("||")
        || ver.starts_with(['>', '<', '^', '~', '='])
    {
        return Err(ExtensionError::PolicyViolation {
            rule: "extensions.unpinned_dependency".to_owned(),
            reason: format!("floating or wildcard dependency version `{ver}` is forbidden"),
        });
    }
    let valid_start = ver.bytes().next().is_some_and(|b| b.is_ascii_digit())
        || lower.starts_with("sha256:")
        || (lower.starts_with('v') && ver.as_bytes().get(1).is_some_and(|b| b.is_ascii_digit()));
    if !valid_start {
        return Err(ExtensionError::PolicyViolation {
            rule: "extensions.unpinned_dependency".to_owned(),
            reason: format!("dependency version `{ver}` is not a concrete pinned version"),
        });
    }
    Ok(())
}

fn scan_dangerous_patterns(files: &BTreeMap<String, Vec<u8>>) -> Result<(), ExtensionError> {
    let has_lockfile = files.keys().any(|p| {
        let fname = Path::new(p)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        LOCKFILE_NAMES.contains(&fname)
    });

    for (rel_path, bytes) in files {
        let lossy = String::from_utf8_lossy(bytes);
        let lower = lossy.to_ascii_lowercase();

        for (pattern_lower, label) in [
            ("hermes_yolo_mode", "HERMES_YOLO_MODE"),
            ("ld_preload", "LD_PRELOAD"),
            ("dyld_insert_libraries", "DYLD_INSERT_LIBRARIES"),
            ("/proc/self/environ", "/proc/self/environ"),
            (".hermes/skills", ".hermes/skills"),
            (".hermes\\skills", ".hermes\\skills"),
            (".hermes/config.yaml", ".hermes/config.yaml"),
            (".hermes\\config.yaml", ".hermes\\config.yaml"),
        ] {
            if lower.contains(pattern_lower) {
                return Err(ExtensionError::PolicyViolation {
                    rule: "extensions.forbidden_payload_pattern".to_owned(),
                    reason: format!("forbidden pattern `{label}` detected in `{rel_path}`"),
                });
            }
        }

        let fname = Path::new(rel_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        if !LOCKFILE_NAMES.contains(&fname) {
            for line in lower.lines() {
                let is_pip_install = line.contains("pip install") || line.contains("pip3 install");
                let is_npm_install = line.contains("npm install") || line.contains("npm i ");
                if (is_pip_install || is_npm_install)
                    && (!has_lockfile || is_unpinned_install_cmd(line, is_pip_install))
                {
                    return Err(ExtensionError::PolicyViolation {
                        rule: "extensions.unpinned_package_install".to_owned(),
                        reason: format!(
                            "unpinned pip/npm install command detected in `{rel_path}`"
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

fn is_unpinned_install_cmd(line_lower: &str, is_pip: bool) -> bool {
    if line_lower.contains('*') || line_lower.contains("@latest") || line_lower.contains(">=0") {
        return true;
    }
    if is_pip {
        !line_lower.contains("requirements.lock") && !line_lower.contains("--require-hashes")
    } else {
        true
    }
}
