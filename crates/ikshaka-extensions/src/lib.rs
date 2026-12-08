#![forbid(unsafe_code)]
//! Isolated dynamic tool, MCP server, and skill lifecycle outside Ikshaka core:
//! discovery, preview, off-sandbox `O_NOFOLLOW` quarantine, inspection, version pinning,
//! hash-chained auditing, and rollback.

pub mod error;

pub use error::ExtensionError;
use ikshaka_core::{ArtifactId, ExtensionKind, ExtensionManifest, ExtensionState};
use ikshaka_storage::AuditPayload;
use serde::{Deserialize, Serialize};
use url::Url;

/// Operator-facing extension discovery preview prior to off-sandbox quarantine and approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionPreview {
    pub id: String,
    pub name: String,
    pub version: String,
    pub kind: ExtensionKind,
    pub source_url: Option<String>,
    pub artifact_sha256: ArtifactId,
    pub lockfile_sha256: Option<String>,
    #[serde(default)]
    pub declared_permissions: Vec<String>,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub dependencies: Vec<String>,
}

impl ExtensionPreview {
    /// Parses and validates an [`ExtensionPreview`] from a declarative TOML manifest.
    pub fn from_toml(raw: &str) -> Result<Self, ExtensionError> {
        let parsed: Self = toml::from_str(raw).map_err(|e| ExtensionError::Validation {
            field: "extension_toml".to_owned(),
            reason: e.to_string(),
        })?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Validates identifier safety, `https://` source URL, SHA-256 lockfile format, and declared metadata.
    pub fn validate(&self) -> Result<(), ExtensionError> {
        validate_safe_extension_id(&self.id)?;
        require_clean_non_empty("name", &self.name)?;
        require_clean_non_empty("version", &self.version)?;

        if let Some(raw_url) = &self.source_url {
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

        if let Some(digest) = &self.lockfile_sha256
            && (digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(ExtensionError::Validation {
                field: "lockfile_sha256".to_owned(),
                reason: "lockfile_sha256 must be a 64-character hex SHA-256 digest".to_owned(),
            });
        }

        for perm in &self.declared_permissions {
            require_clean_non_empty("declared_permissions", perm)?;
        }
        for domain in &self.allowed_domains {
            require_clean_non_empty("allowed_domains", domain)?;
            if domain.chars().any(char::is_whitespace) {
                return Err(ExtensionError::Validation {
                    field: "allowed_domains".to_owned(),
                    reason: format!("domain `{domain}` must not contain whitespace"),
                });
            }
        }
        for dep in &self.dependencies {
            require_clean_non_empty("dependencies", dep)?;
        }
        Ok(())
    }

    /// Converts a validated preview into a domain [`ExtensionManifest`] at the target lifecycle state.
    pub fn into_manifest(
        self,
        state: ExtensionState,
        previous_version: Option<String>,
    ) -> Result<ExtensionManifest, ExtensionError> {
        self.validate()?;
        Ok(ExtensionManifest {
            id: self.id,
            name: self.name,
            version: self.version,
            kind: self.kind,
            source_url: self.source_url,
            artifact_sha256: self.artifact_sha256,
            lockfile_sha256: self.lockfile_sha256,
            declared_permissions: self.declared_permissions,
            allowed_domains: self.allowed_domains,
            state,
            previous_version,
        })
    }

    /// Converts a validated preview into a hash-chainable [`AuditPayload::ExtensionManifest`].
    pub fn to_audit_payload(
        self,
        state: ExtensionState,
        previous_version: Option<String>,
    ) -> Result<AuditPayload, ExtensionError> {
        Ok(AuditPayload::ExtensionManifest(
            self.into_manifest(state, previous_version)?,
        ))
    }
}

fn validate_safe_extension_id(id: &str) -> Result<(), ExtensionError> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed != id
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(ExtensionError::PolicyViolation {
            rule: "extensions.safe_identifier".to_owned(),
            reason: format!("invalid or unsafe extension identifier `{id}`"),
        });
    }
    Ok(())
}

fn require_clean_non_empty(field: &str, value: &str) -> Result<(), ExtensionError> {
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        return Err(ExtensionError::Validation {
            field: field.to_owned(),
            reason: "must be non-empty and free of control characters".to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ikshaka_core::CoreError;

    fn sample_preview() -> ExtensionPreview {
        ExtensionPreview {
            id: "whois-mcp".to_owned(),
            name: "WHOIS Lookup MCP".to_owned(),
            version: "1.2.0".to_owned(),
            kind: ExtensionKind::McpServer,
            source_url: Some("https://extensions.example.net/whois-mcp-1.2.0.tar.gz".to_owned()),
            artifact_sha256: ArtifactId::from_bytes(b"whois-mcp-payload"),
            lockfile_sha256: Some("a".repeat(64)),
            declared_permissions: vec!["net:whois".to_owned()],
            allowed_domains: vec!["whois.iana.org".to_owned()],
            dependencies: vec!["serde@1.0.229".to_owned()],
        }
    }

    #[test]
    fn extension_preview_validates_and_converts_to_manifest() {
        let preview = sample_preview();
        assert!(preview.validate().is_ok());

        let manifest = preview
            .clone()
            .into_manifest(ExtensionState::Previewed, Some("1.1.0".to_owned()))
            .expect("convert valid preview");
        assert_eq!(manifest.id, "whois-mcp");
        assert_eq!(manifest.state, ExtensionState::Previewed);
        assert_eq!(manifest.previous_version.as_deref(), Some("1.1.0"));

        let audit = preview
            .to_audit_payload(ExtensionState::Quarantined, None)
            .expect("convert preview to audit payload");
        assert_eq!(audit.kind_str(), "extension_manifest");

        let toml_raw = format!(
            r#"
id = "dns-skill"
name = "DNS Lookup Skill"
version = "0.4.0"
kind = "skill"
artifact_sha256 = "{}"
declared_permissions = ["dns:read"]
"#,
            ArtifactId::from_bytes(b"dns-skill").as_str()
        );
        let from_toml = ExtensionPreview::from_toml(&toml_raw).expect("parse TOML preview");
        assert_eq!(from_toml.id, "dns-skill");
    }

    #[test]
    fn extension_preview_rejects_traversal_http_and_bad_lockfile() {
        let mut traversal = sample_preview();
        traversal.id = "../etc/passwd".to_owned();
        assert!(matches!(
            traversal.validate(),
            Err(ExtensionError::PolicyViolation { .. })
        ));

        let mut plaintext = sample_preview();
        plaintext.source_url = Some("http://extensions.example.net/pkg.tgz".to_owned());
        assert!(matches!(
            plaintext.validate(),
            Err(ExtensionError::PolicyViolation { .. })
        ));

        let mut bad_lock = sample_preview();
        bad_lock.lockfile_sha256 = Some("not-hex".to_owned());
        assert!(matches!(
            bad_lock.validate(),
            Err(ExtensionError::Validation { .. })
        ));

        let core_err: CoreError = ExtensionError::NotFound {
            extension_id: "missing".to_owned(),
        }
        .into();
        assert!(matches!(core_err, CoreError::NotFound { .. }));
    }
}
