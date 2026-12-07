use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::policy::{DeploymentTopology, SecurityProfile};

/// Maximum uncompressed diagnostic bundle payload (`2 MiB`).
pub const MAX_DIAGNOSTIC_UNCOMPRESSED_BYTES: usize = 2 * 1024 * 1024;

/// Maximum compressed diagnostic archive size (`512 KiB`).
pub const MAX_DIAGNOSTIC_COMPRESSED_BYTES: usize = 512 * 1024;

/// Maximum length of pre-filled GitHub `bug_report.yml` URL (`<= 2,000` bytes).
pub const MAX_ISSUE_URL_BYTES: usize = 2_000;

/// Pinned GitHub issue reporting URL prefix (zero API calls, zero tokens).
pub const GITHUB_BUG_REPORT_BASE_URL: &str = "https://github.com/aka-0x4C3DD/ikshaka/issues/new";

/// Output archive container format for offline R3 diagnostic exports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticArchiveFormat {
    #[default]
    TarGz,
    Zip,
}

/// Per-report diagnostic bundle request; `include_verbose_logs` defaults strictly `false`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticBundleRequest {
    #[serde(default)]
    pub format: DiagnosticArchiveFormat,
    #[serde(default)]
    pub include_verbose_logs: bool,
    pub issue_title: Option<String>,
    pub issue_summary: Option<String>,
}

/// Aggregate scrubbing counts recorded in `DiagnosticManifest`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionCounts {
    pub secrets_scrubbed: u64,
    pub hosts_pseudonymized: u64,
    pub ips_pseudonymized: u64,
    pub users_scrubbed: u64,
    pub raw_blobs_excluded: u64,
}

/// Per-entry digest recorded inside `manifest.json` for tamper-evident archive checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticFileEntry {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

/// `manifest.json` embedded inside offline diagnostic archives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticManifest {
    pub app_version: String,
    pub os_arch: String,
    pub deployment_profile: DeploymentTopology,
    pub security_profile: SecurityProfile,
    pub stage1_backend: String,
    pub verbose_logs_included: bool,
    pub redaction_counts: RedactionCounts,
    pub truncated: bool,
    pub total_bytes: u64,
    pub sha256_entries: Vec<DiagnosticFileEntry>,
}

/// Sanitized `system_summary.json` embedded inside offline diagnostic archives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticSummary {
    pub app_version: String,
    pub os: String,
    pub arch: String,
    pub deployment_topology: DeploymentTopology,
    pub security_profile: SecurityProfile,
    pub stage1_backend: String,
    #[serde(default)]
    pub active_connectors: Vec<String>,
    #[serde(default)]
    pub degraded_components: Vec<String>,
    pub generated_at: DateTime<Utc>,
}

/// Mandatory inspection preview gating local archive writes and `@OpenUrl` issue launch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticPreview {
    pub manifest: DiagnosticManifest,
    pub summary_json: String,
    pub scrubbed_logs_preview: Option<String>,
    pub estimated_compressed_bytes: u64,
    pub prefilled_issue_url: String,
    pub archive_bytes: Vec<u8>,
}
