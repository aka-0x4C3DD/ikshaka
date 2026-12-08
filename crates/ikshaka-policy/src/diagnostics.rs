use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{Cursor, Read, Write};
use std::path::Path;
use std::sync::Mutex;

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use ikshaka_core::{
    CoreError, DeploymentTopology, DiagnosticArchiveFormat, DiagnosticBundleRequest,
    DiagnosticExporter, DiagnosticFileEntry, DiagnosticManifest, DiagnosticPreview,
    DiagnosticSummary, GITHUB_BUG_REPORT_BASE_URL, MAX_DIAGNOSTIC_COMPRESSED_BYTES,
    MAX_DIAGNOSTIC_UNCOMPRESSED_BYTES, MAX_ISSUE_URL_BYTES, RedactionCounts, sha256_hex,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tar::{Archive, Builder, EntryType, Header};
use url::Url;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::redaction::{
    PseudonymKind, SECRET_PREFIXES, SecretScrubber, SessionPseudonymizer, has_token_start_boundary,
    is_internal_ip, is_json_escape_boundary, merge_counts, try_match_ip_at,
};

const ENTRY_MANIFEST: &str = "manifest.json";
const ENTRY_SUMMARY: &str = "system_summary.json";
const ENTRY_VERBOSE_LOGS: &str = "verbose_logs.jsonl";
const ARCHIVE_FILE_MODE: u32 = 0o644;
#[cfg(unix)]
const EXPORT_FILE_MODE: u32 = 0o600;

/// Dual-pass diagnostic scrubber (`DIAG-01`, §6.4) removing secrets, internal IPs/hostnames,
/// usernames/SIDs, `ArtifactVault` blobs, `raw_ref`, and `process_ctx.cmdline`.
pub struct DiagnosticScrubber {
    secret_scrubber: SecretScrubber,
    pseudonymizer: SessionPseudonymizer,
}

impl DiagnosticScrubber {
    /// Creates a `DiagnosticScrubber` with a fresh per-report CSPRNG session salt.
    pub fn new() -> Result<Self, CoreError> {
        Ok(Self {
            secret_scrubber: SecretScrubber::default(),
            pseudonymizer: SessionPseudonymizer::new()?,
        })
    }

    /// Runs a dual-pass scrub over `input`, excluding `ArtifactVault` blobs, `raw_ref`,
    /// `process_ctx.cmdline`, Windows SIDs, secrets, internal IPs, hostnames, and users.
    pub fn scrub_text(&mut self, input: &str) -> (String, RedactionCounts) {
        let mut counts = RedactionCounts::default();

        // Pass 1: exclude raw refs/cmdline/vault blobs + Windows SIDs, then scrub secrets/PII.
        let mut pass1 = exclude_raw_fields(input, &mut counts);
        pass1 = pseudonymize_windows_sids(&pass1, &mut self.pseudonymizer, &mut counts);
        let (pass1_scrubbed, c1) = self
            .secret_scrubber
            .scrub_with_pseudonymizer(&pass1, &mut self.pseudonymizer);
        merge_counts(&mut counts, &c1);

        // Pass 2: re-run exclusions and secret/PII scrubber on Pass 1 output to catch nested leaks.
        let mut pass2 = exclude_raw_fields(&pass1_scrubbed, &mut counts);
        pass2 = pseudonymize_windows_sids(&pass2, &mut self.pseudonymizer, &mut counts);
        let (pass2_scrubbed, c2) = self
            .secret_scrubber
            .scrub_with_pseudonymizer(&pass2, &mut self.pseudonymizer);
        merge_counts(&mut counts, &c2);

        (pass2_scrubbed, counts)
    }

    /// Dual-pass scrubs all fields of a `DiagnosticSummary`.
    pub fn scrub_summary(
        &mut self,
        summary: &DiagnosticSummary,
    ) -> Result<(DiagnosticSummary, RedactionCounts), CoreError> {
        let mut total = RedactionCounts::default();
        let mut out = summary.clone();

        let (ver, c) = self.scrub_text(&out.app_version);
        out.app_version = ver;
        merge_counts(&mut total, &c);

        let (os, c) = self.scrub_text(&out.os);
        out.os = os;
        merge_counts(&mut total, &c);

        let (arch, c) = self.scrub_text(&out.arch);
        out.arch = arch;
        merge_counts(&mut total, &c);

        let (backend, c) = self.scrub_text(&out.stage1_backend);
        out.stage1_backend = backend;
        merge_counts(&mut total, &c);

        for item in &mut out.active_connectors {
            let (s, c) = self.scrub_text(item);
            *item = s;
            merge_counts(&mut total, &c);
        }
        for item in &mut out.degraded_components {
            let (s, c) = self.scrub_text(item);
            *item = s;
            merge_counts(&mut total, &c);
        }

        verify_no_residual_leaks(&out.app_version)?;
        verify_no_residual_leaks(&out.os)?;
        verify_no_residual_leaks(&out.arch)?;
        verify_no_residual_leaks(&out.stage1_backend)?;
        for item in &out.active_connectors {
            verify_no_residual_leaks(item)?;
        }
        for item in &out.degraded_components {
            verify_no_residual_leaks(item)?;
        }

        Ok((out, total))
    }
}

fn exclude_raw_fields(input: &str, counts: &mut RedactionCounts) -> String {
    let mut current = exclude_kv_field(input, "process_ctx.cmdline", "[EXCLUDED:CMDLINE]", counts);
    current = exclude_kv_field(&current, "cmdline", "[EXCLUDED:CMDLINE]", counts);
    current = exclude_kv_field(&current, "raw_ref", "[EXCLUDED:RAW_REF]", counts);
    current = exclude_vault_blobs(&current, counts);
    current
}

fn exclude_kv_field(
    input: &str,
    key: &str,
    replacement: &str,
    counts: &mut RedactionCounts,
) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let bytes = input.as_bytes();

    while i < bytes.len() {
        let rest = &input[i..];
        let matched_json = rest.strip_prefix(&format!("\"{key}\""));
        let matched_plain = if matched_json.is_none()
            && rest.starts_with(key)
            && (i == 0
                || bytes[i - 1].is_ascii_whitespace()
                || bytes[i - 1] == b','
                || is_json_escape_boundary(bytes, i))
        {
            Some(&rest[key.len()..])
        } else {
            None
        };

        if let Some(after_key) = matched_json.or(matched_plain) {
            let ws1 = after_key.len() - after_key.trim_start().len();
            let after_ws1 = &after_key[ws1..];
            if let Some(sep_ch) = after_ws1.chars().next().filter(|c| *c == '=' || *c == ':') {
                let after_sep = &after_ws1[sep_ch.len_utf8()..];
                let ws2 = after_sep.len() - after_sep.trim_start().len();
                let val_slice = &after_sep[ws2..];

                if !val_slice.starts_with(replacement)
                    && !val_slice.starts_with(&format!("\"{replacement}\""))
                {
                    let (val_end, quoted) = scan_kv_value_end(val_slice);
                    if val_end > 0 {
                        let prefix_len = (rest.len() - val_slice.len())
                            + usize::from(quoted && val_slice.starts_with('"'));
                        out.push_str(&rest[..prefix_len]);
                        out.push_str(replacement);
                        if quoted {
                            out.push('"');
                        }
                        counts.raw_blobs_excluded += 1;
                        i += (rest.len() - val_slice.len()) + val_end;
                        continue;
                    }
                }
            }
        }

        let ch = rest.chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn scan_kv_value_end(val_slice: &str) -> (usize, bool) {
    let bytes = val_slice.as_bytes();
    if bytes.is_empty() {
        return (0, false);
    }
    if bytes[0] == b'"' || bytes[0] == b'\'' {
        let quote = bytes[0];
        let mut idx = 1usize;
        let mut escaped = false;
        while idx < bytes.len() {
            if escaped {
                escaped = false;
            } else if bytes[idx] == b'\\' {
                escaped = true;
            } else if bytes[idx] == quote {
                return (idx + 1, quote == b'"');
            }
            idx += 1;
        }
        return (bytes.len(), quote == b'"');
    }
    let mut idx = 0usize;
    while idx < bytes.len()
        && !bytes[idx].is_ascii_whitespace()
        && !matches!(bytes[idx], b',' | b';' | b')' | b'}')
    {
        idx += 1;
    }
    (idx, false)
}

fn exclude_vault_blobs(input: &str, counts: &mut RedactionCounts) -> String {
    let mut current = input.to_owned();
    let has_vault_marker = current.contains("ArtifactVault") || current.contains("artifact_vault");
    for key in ["vault_blob", "raw_payload", "artifact_bytes", "pcap_bytes"] {
        current = exclude_kv_field(&current, key, "[EXCLUDED:ARTIFACT_VAULT_BLOB]", counts);
    }
    if has_vault_marker {
        current = exclude_kv_field(&current, "blob", "[EXCLUDED:ARTIFACT_VAULT_BLOB]", counts);
        current = exclude_kv_field(
            &current,
            "payload",
            "[EXCLUDED:ARTIFACT_VAULT_BLOB]",
            counts,
        );
    }
    current
}

fn pseudonymize_windows_sids(
    input: &str,
    pseudo: &mut SessionPseudonymizer,
    counts: &mut RedactionCounts,
) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if input[i..].starts_with("S-1-") && has_token_start_boundary(bytes, i) {
            let mut end = i + 4;
            let mut dash_count = 2usize;
            let mut valid = true;
            while end < bytes.len() {
                let b = bytes[end];
                if b.is_ascii_digit() {
                    end += 1;
                } else if b == b'-' {
                    dash_count += 1;
                    end += 1;
                } else {
                    break;
                }
            }
            if end == i + 4 || bytes[end - 1] == b'-' || dash_count < 3 {
                valid = false;
            }
            if valid {
                let sid = &input[i..end];
                out.push_str(&pseudo.pseudonymize(PseudonymKind::User, sid));
                counts.users_scrubbed += 1;
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Verifies fail-closed that scrubbed output contains zero known secret prefixes,
/// PEM private key headers, Bearer/Basic secrets, or unredacted internal IPs.
pub fn verify_no_residual_leaks(scrubbed: &str) -> Result<(), CoreError> {
    if scrubbed.contains("-----BEGIN ") && scrubbed.contains("PRIVATE KEY") {
        return Err(CoreError::PolicyViolation {
            rule: "diag_scrubber.residual_leak".to_owned(),
            reason: "unredacted PEM private key survived scrubbing".to_owned(),
        });
    }
    let bytes = scrubbed.as_bytes();
    for prefix in SECRET_PREFIXES {
        let mut offset = 0usize;
        while let Some(rel) = scrubbed[offset..].find(prefix) {
            let pos = offset + rel;
            let after = &scrubbed[pos + prefix.len()..];
            let boundary_ok = has_token_start_boundary(bytes, pos);
            let token_chars = after
                .bytes()
                .take_while(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/')
                })
                .count();
            if boundary_ok && token_chars >= 4 {
                return Err(CoreError::PolicyViolation {
                    rule: "diag_scrubber.residual_leak".to_owned(),
                    reason: format!("unredacted secret prefix `{prefix}` survived scrubbing"),
                });
            }
            offset = pos + prefix.len();
        }
    }
    // Check no unredacted Bearer/Basic auth headers or internal IPv4/IPv6 literals remain
    let mut i = 0usize;
    while i < bytes.len() {
        for kw in [
            "Bearer ", "bearer ", "BEARER ", "Basic ", "basic ", "BASIC ",
        ] {
            if scrubbed[i..].starts_with(kw) && has_token_start_boundary(bytes, i) {
                let after = scrubbed[i + kw.len()..].trim_start_matches(' ');
                if let Some(&first_b) = after.as_bytes().first()
                    && !after.starts_with("[REDACTED:")
                    && !matches!(
                        first_b,
                        b'\n'
                            | b'\r'
                            | b'\t'
                            | b'"'
                            | b'\''
                            | b','
                            | b';'
                            | b')'
                            | b'>'
                            | b'&'
                            | b'\\'
                            | b'}'
                            | b']'
                    )
                {
                    return Err(CoreError::PolicyViolation {
                        rule: "diag_scrubber.residual_leak".to_owned(),
                        reason: format!("unredacted `{}` credential survived scrubbing", kw.trim()),
                    });
                }
            }
        }
        if let Some((end, ip)) = try_match_ip_at(scrubbed, i) {
            if is_internal_ip(ip) {
                return Err(CoreError::PolicyViolation {
                    rule: "diag_scrubber.residual_ip".to_owned(),
                    reason: format!("unredacted internal IP `{ip}` survived scrubbing"),
                });
            }
            i = end.max(i + 1);
            continue;
        }
        let ch = scrubbed[i..].chars().next().unwrap_or('\0');
        i += ch.len_utf8();
    }
    Ok(())
}

/// Builds bounded, flat-path, dual-pass scrubbed `.tar.gz` / `.zip` diagnostic previews
/// and `<= 2,000`-byte `bug_report.yml` URLs (`DIAG-01`, §5.5, §6.4).
#[derive(Debug, Default)]
pub struct DiagnosticBundleBuilder;

impl DiagnosticBundleBuilder {
    /// Builds a mandatory `DiagnosticPreview` enforcing `<= 2 MiB` uncompressed,
    /// `<= 512 KiB` compressed (dropping oldest log lines first with `truncated = true`),
    /// flat `0644` normalized paths, and `<= 2,000`-byte `bug_report.yml` issue URL.
    pub fn build_preview(
        &self,
        request: &DiagnosticBundleRequest,
        summary: &DiagnosticSummary,
        verbose_logs: &[String],
    ) -> Result<DiagnosticPreview, CoreError> {
        let mut scrubber = DiagnosticScrubber::new()?;
        let (scrubbed_summary, mut counts) = scrubber.scrub_summary(summary)?;
        let summary_json = serde_json::to_string_pretty(&scrubbed_summary)?;

        let mut scrubbed_lines = Vec::new();
        if request.include_verbose_logs {
            scrubbed_lines.reserve(verbose_logs.len());
            for raw_line in verbose_logs {
                let (clean, c) = scrubber.scrub_text(raw_line);
                verify_no_residual_leaks(&clean)?;
                merge_counts(&mut counts, &c);
                scrubbed_lines.push(clean);
            }
        }

        let (manifest, scrubbed_logs_preview, archive_bytes) = build_capped_archive(
            request,
            &scrubbed_summary,
            &summary_json,
            &scrubbed_lines,
            &counts,
        )?;

        let prefilled_issue_url = build_prefilled_issue_url(request, &manifest, &mut scrubber)?;

        Ok(DiagnosticPreview {
            estimated_compressed_bytes: archive_bytes.len() as u64,
            manifest,
            summary_json,
            scrubbed_logs_preview,
            prefilled_issue_url,
            archive_bytes,
        })
    }
}

fn build_capped_archive(
    request: &DiagnosticBundleRequest,
    summary: &DiagnosticSummary,
    summary_json: &str,
    scrubbed_lines: &[String],
    counts: &RedactionCounts,
) -> Result<(DiagnosticManifest, Option<String>, Vec<u8>), CoreError> {
    let build_for_start =
        |start_idx: usize| -> Result<(DiagnosticManifest, Option<String>, Vec<u8>), CoreError> {
            let truncated = start_idx > 0;
            let logs_opt = if request.include_verbose_logs {
                let joined = scrubbed_lines[start_idx..].join("\n");
                Some(if joined.is_empty() {
                    joined
                } else {
                    format!("{joined}\n")
                })
            } else {
                None
            };

            let mut sha256_entries = vec![DiagnosticFileEntry {
                path: ENTRY_SUMMARY.to_owned(),
                size_bytes: summary_json.len() as u64,
                sha256: sha256_hex(summary_json.as_bytes()),
            }];
            if let Some(ref logs_str) = logs_opt {
                sha256_entries.push(DiagnosticFileEntry {
                    path: ENTRY_VERBOSE_LOGS.to_owned(),
                    size_bytes: logs_str.len() as u64,
                    sha256: sha256_hex(logs_str.as_bytes()),
                });
            }

            let payload_bytes: u64 =
                summary_json.len() as u64 + logs_opt.as_ref().map_or(0, |s| s.len() as u64);

            let mut manifest = DiagnosticManifest {
                app_version: summary.app_version.clone(),
                os_arch: format!("{}-{}", summary.os, summary.arch),
                deployment_profile: summary.deployment_topology,
                security_profile: summary.security_profile,
                stage1_backend: summary.stage1_backend.clone(),
                verbose_logs_included: request.include_verbose_logs,
                redaction_counts: counts.clone(),
                truncated,
                total_bytes: payload_bytes,
                sha256_entries,
            };

            let manifest_json = converge_manifest_json(&mut manifest, payload_bytes)?;
            let archive_bytes = encode_archive(
                request.format,
                &manifest_json,
                summary_json.as_bytes(),
                logs_opt.as_deref().map(str::as_bytes),
            )?;
            Ok((manifest, logs_opt, archive_bytes))
        };

    let full = build_for_start(0)?;
    if (full.0.total_bytes as usize) <= MAX_DIAGNOSTIC_UNCOMPRESSED_BYTES
        && full.2.len() <= MAX_DIAGNOSTIC_COMPRESSED_BYTES
    {
        return Ok(full);
    }

    if !request.include_verbose_logs || scrubbed_lines.is_empty() {
        return Err(CoreError::CapacityExceeded {
            resource: "diagnostic_bundle".to_owned(),
            limit: MAX_DIAGNOSTIC_COMPRESSED_BYTES,
        });
    }

    // Binary search smallest `start_idx` in 1..=scrubbed_lines.len() dropping oldest lines first.
    let mut lo = 1usize;
    let mut hi = scrubbed_lines.len();
    let mut best: Option<(DiagnosticManifest, Option<String>, Vec<u8>)> = None;

    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        let candidate = build_for_start(mid)?;
        let fits = (candidate.0.total_bytes as usize) <= MAX_DIAGNOSTIC_UNCOMPRESSED_BYTES
            && candidate.2.len() <= MAX_DIAGNOSTIC_COMPRESSED_BYTES;
        if fits {
            best = Some(candidate);
            if mid == 1 {
                break;
            }
            hi = mid - 1;
        } else {
            lo = mid + 1;
        }
    }

    best.ok_or(CoreError::CapacityExceeded {
        resource: "diagnostic_bundle".to_owned(),
        limit: MAX_DIAGNOSTIC_COMPRESSED_BYTES,
    })
}

fn converge_manifest_json(
    manifest: &mut DiagnosticManifest,
    payload_bytes: u64,
) -> Result<Vec<u8>, CoreError> {
    let mut manifest_json = serde_json::to_vec_pretty(manifest)?;
    for _ in 0..4 {
        let expected_total = payload_bytes + manifest_json.len() as u64;
        if manifest.total_bytes == expected_total {
            break;
        }
        manifest.total_bytes = expected_total;
        manifest_json = serde_json::to_vec_pretty(manifest)?;
    }
    Ok(manifest_json)
}

fn validate_flat_entry_name(name: &str) -> Result<(), CoreError> {
    if name.is_empty()
        || name.starts_with(['/', '\\'])
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name == "."
        || name.contains('\0')
        || name.contains(':')
    {
        return Err(CoreError::PolicyViolation {
            rule: "diag_archive.unsafe_entry_path".to_owned(),
            reason: format!("archive entry path `{name}` must be a flat relative filename"),
        });
    }
    Ok(())
}

fn encode_archive(
    format: DiagnosticArchiveFormat,
    manifest_bytes: &[u8],
    summary_bytes: &[u8],
    verbose_logs_bytes: Option<&[u8]>,
) -> Result<Vec<u8>, CoreError> {
    let mut entries: Vec<(&str, &[u8])> = vec![
        (ENTRY_MANIFEST, manifest_bytes),
        (ENTRY_SUMMARY, summary_bytes),
    ];
    if let Some(logs) = verbose_logs_bytes {
        entries.push((ENTRY_VERBOSE_LOGS, logs));
    }

    for (name, _) in &entries {
        validate_flat_entry_name(name)?;
    }

    match format {
        DiagnosticArchiveFormat::TarGz => {
            let gz = GzEncoder::new(Vec::new(), Compression::default());
            let mut builder = Builder::new(gz);
            builder.follow_symlinks(false);
            for (name, data) in entries {
                let mut header = Header::new_ustar();
                header.set_entry_type(EntryType::Regular);
                header.set_mode(ARCHIVE_FILE_MODE);
                header.set_uid(0);
                header.set_gid(0);
                header.set_mtime(0);
                header.set_size(data.len() as u64);
                builder
                    .append_data(&mut header, name, data)
                    .map_err(|e| CoreError::Internal(format!("tar encode failed: {e}")))?;
            }
            let gz_finished = builder
                .into_inner()
                .map_err(|e| CoreError::Internal(format!("tar finish failed: {e}")))?;
            gz_finished
                .finish()
                .map_err(|e| CoreError::Internal(format!("gzip finish failed: {e}")))
        }
        DiagnosticArchiveFormat::Zip => {
            let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
            let options = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .system(zip::System::Unix)
                .unix_permissions(ARCHIVE_FILE_MODE);
            for (name, data) in entries {
                writer
                    .start_file(name, options)
                    .map_err(|e| CoreError::Internal(format!("zip start_file failed: {e}")))?;
                writer
                    .write_all(data)
                    .map_err(|e| CoreError::Internal(format!("zip write failed: {e}")))?;
            }
            let cursor = writer
                .finish()
                .map_err(|e| CoreError::Internal(format!("zip finish failed: {e}")))?;
            Ok(cursor.into_inner())
        }
    }
}

#[derive(Serialize)]
struct CompactIssueManifest<'a> {
    verbose_logs_included: bool,
    truncated: bool,
    total_bytes: u64,
    redaction_counts: &'a ikshaka_core::RedactionCounts,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256_entries: Option<&'a [DiagnosticFileEntry]>,
}

fn build_prefilled_issue_url(
    request: &DiagnosticBundleRequest,
    manifest: &DiagnosticManifest,
    scrubber: &mut DiagnosticScrubber,
) -> Result<String, CoreError> {
    let topology_label = match manifest.deployment_profile {
        DeploymentTopology::OnPremAirGapped => "OnPremAirGapped",
        DeploymentTopology::HybridEdgeCloud => "HybridEdgeCloud",
    };

    let raw_summary = request
        .issue_summary
        .as_deref()
        .unwrap_or("Describe expected vs actual behavior.");
    let (clean_summary, _) = scrubber.scrub_text(raw_summary);
    verify_no_residual_leaks(&clean_summary)?;

    let clean_title = request.issue_title.as_deref().map(|t| {
        let (s, _) = scrubber.scrub_text(t);
        format!("[Bug]: {s}")
    });
    if let Some(ref title) = clean_title {
        verify_no_residual_leaks(title)?;
    }

    let full_manifest_json = serde_json::to_string(&CompactIssueManifest {
        verbose_logs_included: manifest.verbose_logs_included,
        truncated: manifest.truncated,
        total_bytes: manifest.total_bytes,
        redaction_counts: &manifest.redaction_counts,
        sha256_entries: Some(&manifest.sha256_entries),
    })?;
    let compact_manifest_json = serde_json::to_string(&CompactIssueManifest {
        verbose_logs_included: manifest.verbose_logs_included,
        truncated: manifest.truncated,
        total_bytes: manifest.total_bytes,
        redaction_counts: &manifest.redaction_counts,
        sha256_entries: None,
    })?;

    for (manifest_str, include_title) in [
        (&full_manifest_json, true),
        (&compact_manifest_json, true),
        (&compact_manifest_json, false),
    ] {
        let rendered = encode_issue_url(
            manifest,
            topology_label,
            &clean_summary,
            manifest_str,
            if include_title {
                clean_title.as_deref()
            } else {
                None
            },
        )?;
        if rendered.len() <= MAX_ISSUE_URL_BYTES {
            return Ok(rendered);
        }

        // Binary search longest clean_summary prefix fitting <= MAX_ISSUE_URL_BYTES.
        let char_bounds: Vec<usize> = clean_summary
            .char_indices()
            .map(|(i, _)| i)
            .chain(std::iter::once(clean_summary.len()))
            .collect();
        let mut lo = 0usize;
        let mut hi = char_bounds.len().saturating_sub(1);
        let mut best: Option<String> = None;

        while lo <= hi {
            let mid = lo + (hi - lo) / 2;
            let byte_end = char_bounds[mid];
            let truncated_summary = if byte_end < clean_summary.len() {
                format!("{}...", &clean_summary[..byte_end])
            } else {
                clean_summary.clone()
            };
            let candidate = encode_issue_url(
                manifest,
                topology_label,
                &truncated_summary,
                manifest_str,
                if include_title {
                    clean_title.as_deref()
                } else {
                    None
                },
            )?;
            if candidate.len() <= MAX_ISSUE_URL_BYTES {
                best = Some(candidate);
                lo = mid + 1;
            } else if mid == 0 {
                break;
            } else {
                hi = mid - 1;
            }
        }
        if let Some(url) = best {
            return Ok(url);
        }
    }

    Err(CoreError::CapacityExceeded {
        resource: "github_issue_url_bytes".to_owned(),
        limit: MAX_ISSUE_URL_BYTES,
    })
}

fn encode_issue_url(
    manifest: &DiagnosticManifest,
    topology_label: &str,
    summary_text: &str,
    bundle_manifest_json: &str,
    title: Option<&str>,
) -> Result<String, CoreError> {
    let mut url = Url::parse(GITHUB_BUG_REPORT_BASE_URL)
        .map_err(|e| CoreError::Internal(format!("invalid pinned GitHub URL: {e}")))?;
    {
        let mut q = url.query_pairs_mut();
        q.append_pair("template", "bug_report.yml");
        if let Some(t) = title {
            q.append_pair("title", t);
        }
        q.append_pair("app_version", &manifest.app_version);
        q.append_pair("os_arch", &manifest.os_arch);
        q.append_pair("deployment_profile", topology_label);
        q.append_pair("stage1_backend", &manifest.stage1_backend);
        q.append_pair("summary", summary_text);
        q.append_pair("bundle_manifest", bundle_manifest_json);
    }
    Ok(url.into())
}

/// Offline `DiagnosticExporter` enforcing preview registration / confirmation tokens,
/// archive integrity & path-safety verification, `<= 2 MiB`/`<= 512 KiB` caps, and
/// `O_NOFOLLOW` + `0600` local archive writes.
pub struct PolicyDiagnosticExporter {
    builder: DiagnosticBundleBuilder,
    issued_previews: Mutex<HashMap<[u8; 32], String>>,
    require_explicit_token: bool,
}

impl PolicyDiagnosticExporter {
    /// Creates an exporter supporting both `DiagnosticExporter` trait calls and explicit
    /// confirmation-token gating.
    pub fn new() -> Result<Self, CoreError> {
        Ok(Self {
            builder: DiagnosticBundleBuilder,
            issued_previews: Mutex::new(HashMap::new()),
            require_explicit_token: false,
        })
    }

    /// Creates an exporter that rejects `DiagnosticExporter::export_bundle` unless
    /// `export_bundle_with_token` is used with the matching `DiagnosticPreview` token.
    pub fn new_strict_token_gated() -> Result<Self, CoreError> {
        Ok(Self {
            builder: DiagnosticBundleBuilder,
            issued_previews: Mutex::new(HashMap::new()),
            require_explicit_token: true,
        })
    }

    /// Builds a `DiagnosticPreview` and returns an associated CSPRNG confirmation token.
    pub fn build_preview_with_token(
        &self,
        request: &DiagnosticBundleRequest,
        summary: &DiagnosticSummary,
        verbose_logs: &[String],
    ) -> Result<(DiagnosticPreview, String), CoreError> {
        let preview = self.builder.build_preview(request, summary, verbose_logs)?;
        let digest = preview_digest(&preview)?;
        let mut raw_tok = [0u8; 24];
        getrandom::fill(&mut raw_tok)
            .map_err(|e| CoreError::Internal(format!("OS CSPRNG failure: {e}")))?;
        let token = hex_encode(&raw_tok);

        let mut guard = self
            .issued_previews
            .lock()
            .map_err(|_| CoreError::Internal("preview ledger lock poisoned".to_owned()))?;
        guard.insert(digest, token.clone());
        Ok((preview, token))
    }

    /// Exports `preview` to `output_path` only when `confirmation_token` matches the
    /// registered preview token and all archive/symlink checks pass.
    pub fn export_bundle_with_token(
        &self,
        preview: &DiagnosticPreview,
        confirmation_token: &str,
        output_path: &Path,
    ) -> Result<DiagnosticManifest, CoreError> {
        let digest = preview_digest(preview)?;
        {
            let guard = self
                .issued_previews
                .lock()
                .map_err(|_| CoreError::Internal("preview ledger lock poisoned".to_owned()))?;
            let expected = guard
                .get(&digest)
                .ok_or_else(|| CoreError::PolicyViolation {
                    rule: "diag_export.preview_required".to_owned(),
                    reason: "DiagnosticPreview was not generated or was tampered with".to_owned(),
                })?;
            if !constant_time_eq(expected.as_bytes(), confirmation_token.as_bytes()) {
                return Err(CoreError::ApprovalDenied {
                    reason: "invalid DiagnosticPreview confirmation token".to_owned(),
                });
            }
        }
        verify_and_write_preview(preview, output_path)
    }
}

impl DiagnosticExporter for PolicyDiagnosticExporter {
    fn build_preview(
        &self,
        request: &DiagnosticBundleRequest,
        summary: &DiagnosticSummary,
        verbose_logs: &[String],
    ) -> Result<DiagnosticPreview, CoreError> {
        let (preview, _) = self.build_preview_with_token(request, summary, verbose_logs)?;
        Ok(preview)
    }

    fn export_bundle(
        &self,
        preview: &DiagnosticPreview,
        output_path: &Path,
    ) -> Result<DiagnosticManifest, CoreError> {
        if self.require_explicit_token {
            return Err(CoreError::PolicyViolation {
                rule: "diag_export.token_required".to_owned(),
                reason: "confirmation token required via export_bundle_with_token".to_owned(),
            });
        }
        let digest = preview_digest(preview)?;
        {
            let guard = self
                .issued_previews
                .lock()
                .map_err(|_| CoreError::Internal("preview ledger lock poisoned".to_owned()))?;
            if !guard.contains_key(&digest) {
                return Err(CoreError::PolicyViolation {
                    rule: "diag_export.preview_required".to_owned(),
                    reason: "DiagnosticPreview was not generated or was tampered with".to_owned(),
                });
            }
        }
        verify_and_write_preview(preview, output_path)
    }
}

fn preview_digest(preview: &DiagnosticPreview) -> Result<[u8; 32], CoreError> {
    let mut hasher = Sha256::new();
    hasher.update(serde_json::to_vec(&preview.manifest)?);
    hasher.update(preview.summary_json.as_bytes());
    hasher.update(
        preview
            .scrubbed_logs_preview
            .as_deref()
            .unwrap_or("")
            .as_bytes(),
    );
    hasher.update(preview.prefilled_issue_url.as_bytes());
    hasher.update(&preview.archive_bytes);
    let out: [u8; 32] = hasher.finalize().into();
    Ok(out)
}

fn verify_and_write_preview(
    preview: &DiagnosticPreview,
    output_path: &Path,
) -> Result<DiagnosticManifest, CoreError> {
    if !preview
        .prefilled_issue_url
        .starts_with(GITHUB_BUG_REPORT_BASE_URL)
        || preview.prefilled_issue_url.len() > MAX_ISSUE_URL_BYTES
    {
        return Err(CoreError::PolicyViolation {
            rule: "diag_export.invalid_issue_url".to_owned(),
            reason: "prefilled issue URL violates pinned prefix or 2,000-byte limit".to_owned(),
        });
    }
    if preview.archive_bytes.is_empty()
        || preview.archive_bytes.len() > MAX_DIAGNOSTIC_COMPRESSED_BYTES
    {
        return Err(CoreError::CapacityExceeded {
            resource: "diagnostic_compressed_bytes".to_owned(),
            limit: MAX_DIAGNOSTIC_COMPRESSED_BYTES,
        });
    }
    if (preview.manifest.total_bytes as usize) > MAX_DIAGNOSTIC_UNCOMPRESSED_BYTES {
        return Err(CoreError::CapacityExceeded {
            resource: "diagnostic_uncompressed_bytes".to_owned(),
            limit: MAX_DIAGNOSTIC_UNCOMPRESSED_BYTES,
        });
    }

    verify_archive_contents(preview)?;
    write_nofollow_0600(output_path, &preview.archive_bytes)?;
    Ok(preview.manifest.clone())
}

fn verify_archive_contents(preview: &DiagnosticPreview) -> Result<(), CoreError> {
    let entries_map = if preview.archive_bytes.starts_with(&[0x1f, 0x8b]) {
        read_and_verify_targz(&preview.archive_bytes)?
    } else if preview.archive_bytes.starts_with(b"PK") {
        read_and_verify_zip(&preview.archive_bytes)?
    } else {
        return Err(CoreError::Validation {
            field: "archive_bytes".to_owned(),
            reason: "unrecognized diagnostic archive format".to_owned(),
        });
    };

    if !entries_map.contains_key(ENTRY_MANIFEST) || !entries_map.contains_key(ENTRY_SUMMARY) {
        return Err(CoreError::Validation {
            field: "archive_bytes".to_owned(),
            reason: "archive missing manifest.json or system_summary.json".to_owned(),
        });
    }
    for name in entries_map.keys() {
        let allowed = name == ENTRY_MANIFEST
            || name == ENTRY_SUMMARY
            || (preview.manifest.verbose_logs_included && name == ENTRY_VERBOSE_LOGS);
        if !allowed {
            return Err(CoreError::PolicyViolation {
                rule: "diag_archive.unexpected_entry".to_owned(),
                reason: format!("unexpected archive entry `{name}`"),
            });
        }
    }

    let archived_manifest: DiagnosticManifest =
        serde_json::from_slice(&entries_map[ENTRY_MANIFEST])?;
    if archived_manifest != preview.manifest {
        return Err(CoreError::IntegrityMismatch {
            expected: serde_json::to_string(&preview.manifest)?,
            actual: serde_json::to_string(&archived_manifest)?,
        });
    }

    let sum_uncompressed: usize = entries_map.values().map(Vec::len).sum();
    if sum_uncompressed > MAX_DIAGNOSTIC_UNCOMPRESSED_BYTES {
        return Err(CoreError::CapacityExceeded {
            resource: "diagnostic_uncompressed_bytes".to_owned(),
            limit: MAX_DIAGNOSTIC_UNCOMPRESSED_BYTES,
        });
    }

    for expected in &preview.manifest.sha256_entries {
        let bytes = entries_map
            .get(&expected.path)
            .ok_or_else(|| CoreError::Validation {
                field: "sha256_entries".to_owned(),
                reason: format!("missing archived entry `{}`", expected.path),
            })?;
        let actual_sha = sha256_hex(bytes);
        if actual_sha != expected.sha256 {
            return Err(CoreError::IntegrityMismatch {
                expected: expected.sha256.clone(),
                actual: actual_sha,
            });
        }
    }

    Ok(())
}

fn read_and_verify_targz(bytes: &[u8]) -> Result<HashMap<String, Vec<u8>>, CoreError> {
    let gz = GzDecoder::new(Cursor::new(bytes));
    let mut tar = Archive::new(gz);
    let mut map = HashMap::new();
    let entries = tar.entries().map_err(|e| CoreError::Validation {
        field: "archive_bytes".to_owned(),
        reason: format!("corrupt tar.gz: {e}"),
    })?;

    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| CoreError::Validation {
            field: "archive_bytes".to_owned(),
            reason: format!("corrupt tar entry: {e}"),
        })?;
        if !entry.header().entry_type().is_file() {
            return Err(CoreError::PolicyViolation {
                rule: "diag_archive.non_regular_entry".to_owned(),
                reason: "diagnostic tar archive must contain only regular files".to_owned(),
            });
        }
        let path_str = entry
            .path()
            .map_err(|e| CoreError::Validation {
                field: "archive_bytes".to_owned(),
                reason: format!("invalid tar entry path: {e}"),
            })?
            .to_string_lossy()
            .into_owned();
        validate_flat_entry_name(&path_str)?;
        let mode = entry.header().mode().unwrap_or(0) & 0o777;
        if mode != ARCHIVE_FILE_MODE {
            return Err(CoreError::PolicyViolation {
                rule: "diag_archive.unsafe_mode".to_owned(),
                reason: format!("archive entry `{path_str}` has mode {mode:o}, expected 644"),
            });
        }
        let mut buf = Vec::new();
        entry
            .read_to_end(&mut buf)
            .map_err(|e| CoreError::Validation {
                field: "archive_bytes".to_owned(),
                reason: format!("failed reading tar entry: {e}"),
            })?;
        if map.insert(path_str.clone(), buf).is_some() {
            return Err(CoreError::PolicyViolation {
                rule: "diag_archive.duplicate_entry".to_owned(),
                reason: format!("duplicate archive entry `{path_str}`"),
            });
        }
    }
    Ok(map)
}

fn read_and_verify_zip(bytes: &[u8]) -> Result<HashMap<String, Vec<u8>>, CoreError> {
    let mut zip = ZipArchive::new(Cursor::new(bytes)).map_err(|e| CoreError::Validation {
        field: "archive_bytes".to_owned(),
        reason: format!("corrupt zip: {e}"),
    })?;
    let mut map = HashMap::new();
    for idx in 0..zip.len() {
        let mut entry = zip.by_index(idx).map_err(|e| CoreError::Validation {
            field: "archive_bytes".to_owned(),
            reason: format!("corrupt zip entry: {e}"),
        })?;
        if entry.is_symlink() || entry.is_dir() {
            return Err(CoreError::PolicyViolation {
                rule: "diag_archive.non_regular_entry".to_owned(),
                reason: "diagnostic zip archive must contain only regular files".to_owned(),
            });
        }
        let name = entry
            .name()
            .map_err(|e| CoreError::Validation {
                field: "archive_bytes".to_owned(),
                reason: format!("invalid zip entry name: {e}"),
            })?
            .into_owned();
        validate_flat_entry_name(&name)?;
        if let Some(mode) = entry.unix_mode()
            && (mode & 0o777) != ARCHIVE_FILE_MODE
        {
            return Err(CoreError::PolicyViolation {
                rule: "diag_archive.unsafe_mode".to_owned(),
                reason: format!(
                    "zip entry `{name}` has mode {:o}, expected 644",
                    mode & 0o777
                ),
            });
        }
        let mut buf = Vec::new();
        entry
            .read_to_end(&mut buf)
            .map_err(|e| CoreError::Validation {
                field: "archive_bytes".to_owned(),
                reason: format!("failed reading zip entry: {e}"),
            })?;
        if map.insert(name.clone(), buf).is_some() {
            return Err(CoreError::PolicyViolation {
                rule: "diag_archive.duplicate_entry".to_owned(),
                reason: format!("duplicate zip archive entry `{name}`"),
            });
        }
    }
    Ok(map)
}

fn write_nofollow_0600(output_path: &Path, data: &[u8]) -> Result<(), CoreError> {
    if output_path.as_os_str().is_empty() {
        return Err(CoreError::Validation {
            field: "output_path".to_owned(),
            reason: "output_path must not be empty".to_owned(),
        });
    }
    if let Ok(meta) = std::fs::symlink_metadata(output_path) {
        if meta.file_type().is_symlink() {
            return Err(CoreError::PolicyViolation {
                rule: "diag_export.symlink_rejected".to_owned(),
                reason: "refusing to export diagnostic bundle to a symlink".to_owned(),
            });
        }
        if meta.file_type().is_dir() {
            return Err(CoreError::Validation {
                field: "output_path".to_owned(),
                reason: "output_path must refer to a file, not a directory".to_owned(),
            });
        }
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        opts.mode(EXPORT_FILE_MODE).custom_flags(libc::O_NOFOLLOW);
        let mut file = opts.open(output_path).map_err(|err| {
            if err.raw_os_error() == Some(libc::ELOOP) {
                CoreError::PolicyViolation {
                    rule: "diag_export.symlink_rejected".to_owned(),
                    reason: "O_NOFOLLOW rejected symlink destination".to_owned(),
                }
            } else {
                CoreError::Storage(format!("failed opening `{}`: {err}", output_path.display()))
            }
        })?;
        let meta = file
            .metadata()
            .map_err(|e| CoreError::Storage(format!("metadata failed: {e}")))?;
        if !meta.file_type().is_file() {
            return Err(CoreError::PolicyViolation {
                rule: "diag_export.non_regular_target".to_owned(),
                reason: "diagnostic export destination is not a regular file".to_owned(),
            });
        }
        file.set_permissions(std::fs::Permissions::from_mode(EXPORT_FILE_MODE))
            .map_err(|e| CoreError::Storage(format!("chmod 0600 failed: {e}")))?;
        file.write_all(data)
            .map_err(|e| CoreError::Storage(format!("write failed: {e}")))?;
        file.sync_all()
            .map_err(|e| CoreError::Storage(format!("sync failed: {e}")))?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        let mut file = opts.open(output_path).map_err(|e| {
            CoreError::Storage(format!("failed opening `{}`: {e}", output_path.display()))
        })?;
        let meta = file
            .metadata()
            .map_err(|e| CoreError::Storage(format!("metadata failed: {e}")))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(CoreError::PolicyViolation {
                rule: "diag_export.symlink_rejected".to_owned(),
                reason: "diagnostic export target must be a regular non-symlink file".to_owned(),
            });
        }
        file.write_all(data)
            .map_err(|e| CoreError::Storage(format!("write failed: {e}")))?;
        file.sync_all()
            .map_err(|e| CoreError::Storage(format!("sync failed: {e}")))?;
        Ok(())
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
