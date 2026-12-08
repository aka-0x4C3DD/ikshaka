use ikshaka_core::{
    EntityKind, EntityRef, EventEnvelope, RedactionCounts, RedactionState, Severity, sha256_hex,
};
use ikshaka_graph::GraphAnomalyReport;
use ikshaka_policy::{
    HybridEgressGate, PseudonymKind, SecretScrubber, SessionPseudonymizer,
    frame_untrusted_telemetry, is_internal_ip, is_strict_file_hash, verify_no_residual_leaks,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::error::TriageError;
use crate::profile::{System1DangerZone, System1EndpointProfile};

const DEFAULT_MAX_EVENTS_PER_WINDOW: usize = 64;
const INTERNAL_HOST_SUFFIXES: &[&str] = &[
    ".internal",
    ".local",
    ".corp",
    ".lan",
    ".home",
    ".intranet",
    ".localdomain",
    ".private",
];

/// Conservative upper-bound token estimator (`max(bytes/3, chars/2, words) + framing margin`)
/// so Stage 1 requests never exceed fail-closed endpoint limits (`<=4k` SemIf, `<=6k` Kev<=9B, `<=48k` 27B/Jev).
pub fn estimate_tokens(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    let byte_est = text.len().div_ceil(3);
    let char_est = text.chars().count().div_ceil(2);
    let word_est = text.split_whitespace().count();
    byte_est.max(char_est).max(word_est) + 24
}

/// Condensed, XML-framed, optionally PII-scrubbed Stage 1 graph + telemetry payload ready
/// for `POST /v1/systemone`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CondensedWindow {
    pub window_id: Uuid,
    pub snapshot_id: Uuid,
    pub tenant_scope: String,
    pub event_ids: Vec<Uuid>,
    pub redaction_state: RedactionState,
    pub redaction_counts: RedactionCounts,
    pub framed_telemetry: String,
    pub estimated_tokens: usize,
    pub prompt_sha256: String,
    pub max_severity: Severity,
    pub anomaly_report: GraphAnomalyReport,
    pub raw_refs_stripped: usize,
}

/// Condenses a `GraphAnomalyReport` and event batch within a target endpoint's token cap,
/// applying mandatory XML delimiter framing (`ST1-T1`) and Hybrid PII scrubbing (`ST1-I1`).
#[derive(Debug, Clone)]
pub struct WindowCondenser {
    pub max_events_per_window: usize,
}

impl Default for WindowCondenser {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_EVENTS_PER_WINDOW)
    }
}

impl WindowCondenser {
    /// Creates a condenser capping per-window framed event entries to `max_events_per_window`.
    pub fn new(max_events_per_window: usize) -> Self {
        Self {
            max_events_per_window: max_events_per_window.max(1),
        }
    }

    /// Condenses `report` and `events` for `profile`, enforcing Hybrid PII/raw-blob gates and token ceiling.
    pub fn condense(
        &self,
        report: &GraphAnomalyReport,
        events: &[EventEnvelope],
        profile: &System1EndpointProfile,
        hybrid_gate: Option<&HybridEgressGate>,
        pseudonymizer: Option<&mut SessionPseudonymizer>,
    ) -> Result<CondensedWindow, TriageError> {
        self.condense_with_danger_zone(
            report,
            events,
            profile,
            System1DangerZone::default(),
            hybrid_gate,
            pseudonymizer,
        )
    }

    /// Condenses `report` and `events` for `profile` with explicit danger-zone limits,
    /// enforcing Hybrid PII/raw-blob gates and fail-closed token ceilings (zero silent truncation).
    pub fn condense_with_danger_zone(
        &self,
        report: &GraphAnomalyReport,
        events: &[EventEnvelope],
        profile: &System1EndpointProfile,
        danger_zone: System1DangerZone,
        hybrid_gate: Option<&HybridEgressGate>,
        pseudonymizer: Option<&mut SessionPseudonymizer>,
    ) -> Result<CondensedWindow, TriageError> {
        profile.validate_with_danger_zone(danger_zone)?;

        let requires_scrub = profile.must_scrub_pii();
        let mut counts = RedactionCounts::default();
        let mut raw_refs_stripped = 0usize;
        let mut stripped_ref_ids = Vec::new();

        let (prepared_events, sanitized_report, tenant_scope, redaction_state) = if requires_scrub {
            let gate = hybrid_gate.ok_or_else(|| TriageError::PolicyViolation {
                rule: "triage.hybrid_gate_required".to_owned(),
                reason:
                    "HybridEgressGate is required before sending telemetry to remote/cloud System-1"
                        .to_owned(),
            })?;
            let pseudo = pseudonymizer.ok_or_else(|| TriageError::PolicyViolation {
                rule: "triage.pseudonymizer_required".to_owned(),
                reason: "SessionPseudonymizer is required before sending telemetry to remote/cloud System-1".to_owned(),
            })?;

            let cross_scrubber = build_known_entity_scrubber(report, events);
            let mut out_events = Vec::with_capacity(events.len());
            for ev in events {
                if let Some(raw_ref) = &ev.raw_ref {
                    raw_refs_stripped += 1;
                    stripped_ref_ids.push(raw_ref.as_str().to_owned());
                }
                let (mut scrubbed, c) = gate.prepare_envelope_for_hybrid(ev, pseudo)?;
                gate.validate_hybrid_envelope_egress(&scrubbed)?;
                merge_counts(&mut counts, &c);
                scrub_cross_event_strings(&mut scrubbed, &cross_scrubber, pseudo, &mut counts)?;
                out_events.push(scrubbed);
            }

            let scrubbed_report = scrub_graph_report(report, &cross_scrubber, pseudo, &mut counts);
            let tenant = out_events
                .first()
                .map(|e| e.tenant_scope.clone())
                .unwrap_or_else(|| "scrubbed".to_owned());
            (
                out_events,
                scrubbed_report,
                tenant,
                RedactionState::PiiScrubbed,
            )
        } else {
            let mut out_events = Vec::with_capacity(events.len());
            for ev in events {
                let mut stripped = ev.clone();
                if let Some(raw_ref) = stripped.raw_ref.take() {
                    raw_refs_stripped += 1;
                    counts.raw_blobs_excluded += 1;
                    stripped_ref_ids.push(raw_ref.as_str().to_owned());
                }
                out_events.push(stripped);
            }
            let tenant = events
                .first()
                .map(|e| e.tenant_scope.clone())
                .unwrap_or_else(|| "local".to_owned());
            (out_events, report.clone(), tenant, RedactionState::RawLocal)
        };

        let mut ranked_events = prepared_events;
        ranked_events.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| b.ingest_ts.cmp(&a.ingest_ts))
        });
        ranked_events.truncate(self.max_events_per_window.max(1));

        let graph_header = serde_json::to_string(&json!({
            "snapshot_id": sanitized_report.snapshot.snapshot_id,
            "composite_score": sanitized_report.composite_score,
            "non_benign_floor": sanitized_report.non_benign_floor,
            "floor_reasons": sanitized_report.floor_reasons,
            "vector": sanitized_report.vector,
            "node_count": sanitized_report.snapshot.nodes.len(),
            "edge_count": sanitized_report.snapshot.edges.len(),
            "nodes": sanitized_report.snapshot.nodes.iter().map(|n| (&n.kind, &n.id)).collect::<Vec<_>>(),
            "edges": sanitized_report.snapshot.edges.iter().map(|e| (&e.from_id, &e.relation, &e.to_id, e.event_count)).collect::<Vec<_>>(),
        }))?;

        let mut included_ids = Vec::with_capacity(ranked_events.len());
        let mut max_severity = Severity::Info;

        let header_block = frame_untrusted_telemetry(
            "ikshaka-graph",
            &sanitized_report.snapshot.snapshot_id.to_string(),
            &graph_header,
        );
        let base_tokens = estimate_tokens(&header_block);
        if base_tokens > profile.max_tokens {
            return Err(TriageError::TokenBudgetExceeded {
                estimated_tokens: base_tokens,
                limit: profile.max_tokens,
                endpoint_kind: profile.kind.as_str().to_owned(),
            });
        }

        let mut running_payload = header_block;
        for ev in &ranked_events {
            max_severity = max_severity.max(ev.severity);
            let ev_summary = serde_json::to_string(&json!({
                "event_id": ev.event_id,
                "source_ts": ev.source_ts,
                "ingest_ts": ev.ingest_ts,
                "source_kind": ev.source_kind,
                "source_instance": ev.source_instance,
                "host_id": ev.host_id,
                "tenant_scope": ev.tenant_scope,
                "severity": ev.severity,
                "confidence": ev.confidence,
                "mitre_tactics": ev.mitre_tactics,
                "entities": ev.entities.iter().map(|e| (&e.kind, &e.id)).collect::<Vec<_>>(),
                "network_tuple": ev.network_tuple,
                "process_ctx": ev.process_ctx.as_ref().map(|p| json!({
                    "pid": p.pid,
                    "ppid": p.ppid,
                    "exe": p.exe,
                    "cmdline": p.cmdline,
                    "sha256": p.sha256,
                })),
            }))?;
            let framed_ev = frame_untrusted_telemetry(
                &ev.source_instance,
                &ev.event_id.to_string(),
                &ev_summary,
            );
            let candidate = format!("{running_payload}\n{framed_ev}");
            let candidate_tokens = estimate_tokens(&candidate);
            if candidate_tokens > profile.max_tokens {
                return Err(TriageError::TokenBudgetExceeded {
                    estimated_tokens: candidate_tokens,
                    limit: profile.max_tokens,
                    endpoint_kind: profile.kind.as_str().to_owned(),
                });
            }
            running_payload = candidate;
            included_ids.push(ev.event_id);
        }

        if requires_scrub {
            verify_no_residual_leaks(&running_payload)?;
            verify_no_hybrid_egress_leaks(&running_payload)?;
            for ref_id in &stripped_ref_ids {
                if running_payload.contains(ref_id) {
                    return Err(TriageError::PolicyViolation {
                        rule: "triage.raw_ref_leak".to_owned(),
                        reason: "stripped raw_ref ArtifactId appeared in framed telemetry"
                            .to_owned(),
                    });
                }
            }
        }

        let estimated_tokens = estimate_tokens(&running_payload);
        if estimated_tokens > profile.max_tokens {
            return Err(TriageError::TokenBudgetExceeded {
                estimated_tokens,
                limit: profile.max_tokens,
                endpoint_kind: profile.kind.as_str().to_owned(),
            });
        }
        let prompt_sha256 = sha256_hex(running_payload.as_bytes());

        Ok(CondensedWindow {
            window_id: Uuid::now_v7(),
            snapshot_id: sanitized_report.snapshot.snapshot_id,
            tenant_scope,
            event_ids: included_ids,
            redaction_state,
            redaction_counts: counts,
            framed_telemetry: running_payload,
            estimated_tokens,
            prompt_sha256,
            max_severity,
            anomaly_report: sanitized_report,
            raw_refs_stripped,
        })
    }
}

fn count_preceding_backslashes(bytes: &[u8], idx: usize) -> usize {
    let mut count = 0usize;
    let mut i = idx;
    while i > 0 && bytes[i - 1] == b'\\' {
        count += 1;
        i -= 1;
    }
    count
}

fn is_json_escape_boundary(bytes: &[u8], pos: usize) -> bool {
    if pos >= 2
        && matches!(bytes[pos - 1], b'n' | b'r' | b't' | b'b' | b'f')
        && !count_preceding_backslashes(bytes, pos - 1).is_multiple_of(2)
    {
        return true;
    }
    pos >= 6
        && bytes[pos - 5] == b'u'
        && bytes[pos - 4..pos].iter().all(|b| b.is_ascii_hexdigit())
        && !count_preceding_backslashes(bytes, pos - 5).is_multiple_of(2)
}

fn has_json_escape_token_boundary(bytes: &[u8], pos: usize) -> bool {
    pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric() || is_json_escape_boundary(bytes, pos)
}

/// Checks serialized Hybrid egress payloads for non-redacted auth headers, URL userinfo,
/// or internal hostnames that must never leave an on-prem enclave.
pub(crate) fn verify_no_hybrid_egress_leaks(payload: &str) -> Result<(), TriageError> {
    verify_no_residual_leaks(payload)?;
    let bytes = payload.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        // Reject unredacted Bearer / Basic auth headers
        for kw in [
            "Bearer ", "bearer ", "BEARER ", "Basic ", "basic ", "BASIC ",
        ] {
            if payload[i..].starts_with(kw) && has_json_escape_token_boundary(bytes, i) {
                let after = &payload[i + kw.len()..];
                if !after.is_empty() && !after.starts_with("[REDACTED:") {
                    return Err(TriageError::PolicyViolation {
                        rule: "triage.hybrid_residual_auth_header".to_owned(),
                        reason: format!("unredacted `{}` credential survived scrubbing", kw.trim()),
                    });
                }
            }
        }

        // Reject unredacted scheme://user:pass@ URL credentials
        if payload[i..].starts_with("://") && i > 0 {
            let mut scan = i + 3;
            let mut at_pos = None;
            while scan < bytes.len() {
                if payload[scan..].starts_with("&quot;")
                    || payload[scan..].starts_with("&apos;")
                    || payload[scan..].starts_with("&lt;")
                    || payload[scan..].starts_with("&gt;")
                {
                    break;
                }
                let b = bytes[scan];
                if b == b'@' {
                    at_pos = Some(scan);
                } else if b.is_ascii_whitespace()
                    || matches!(b, b'/' | b'?' | b'#' | b'"' | b'\'' | b'<' | b'>' | b'\\')
                {
                    break;
                }
                scan += 1;
            }
            if let Some(at) = at_pos {
                let userinfo = &payload[i + 3..at];
                if !userinfo.is_empty() && userinfo != "[REDACTED:URL_CREDENTIALS]" {
                    return Err(TriageError::PolicyViolation {
                        rule: "triage.hybrid_residual_url_userinfo".to_owned(),
                        reason: "unredacted URL credentials survived scrubbing".to_owned(),
                    });
                }
            }
        }

        let ch = payload[i..].chars().next().unwrap_or('\0');
        i += ch.len_utf8();
    }

    // Reject internal host suffixes (.internal, .corp, .lan, .local, etc.)
    for raw_tok in
        payload.split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '.' | '_'))
    {
        let norm = raw_tok.trim_end_matches('.').to_ascii_lowercase();
        if INTERNAL_HOST_SUFFIXES
            .iter()
            .any(|suffix| norm.len() > suffix.len() && norm.ends_with(suffix))
        {
            return Err(TriageError::PolicyViolation {
                rule: "triage.hybrid_residual_internal_host".to_owned(),
                reason: format!("unredacted internal hostname `{norm}` survived scrubbing"),
            });
        }
    }

    Ok(())
}

fn build_known_entity_scrubber(
    report: &GraphAnomalyReport,
    events: &[EventEnvelope],
) -> SecretScrubber {
    let mut scrubber = SecretScrubber::default();
    let register_ent = |scrubber: &mut SecretScrubber, ent: &EntityRef| match ent.kind {
        EntityKind::Host => {
            scrubber.add_internal_host(&ent.id);
            scrubber.add_internal_host(&ent.label);
        }
        EntityKind::User => {
            scrubber.add_user(&ent.id);
            scrubber.add_user(&ent.label);
        }
        _ => {}
    };

    for node in &report.snapshot.nodes {
        register_ent(&mut scrubber, node);
    }
    if let Some(root) = &report.snapshot.root_entity {
        register_ent(&mut scrubber, root);
    }
    for ev in events {
        if let Some(host_id) = &ev.host_id {
            scrubber.add_internal_host(host_id);
        }
        for ent in &ev.entities {
            register_ent(&mut scrubber, ent);
        }
    }
    scrubber
}

fn scrub_cross_event_strings(
    ev: &mut EventEnvelope,
    scrubber: &SecretScrubber,
    pseudo: &mut SessionPseudonymizer,
    counts: &mut RedactionCounts,
) -> Result<(), TriageError> {
    let (inst, c) = scrubber.scrub_with_pseudonymizer(&ev.source_instance, pseudo);
    ev.source_instance = inst;
    merge_counts(counts, &c);
    let (tenant, c) = scrubber.scrub_with_pseudonymizer(&ev.tenant_scope, pseudo);
    ev.tenant_scope = tenant;
    merge_counts(counts, &c);
    for tactic in &mut ev.mitre_tactics {
        let (clean, c) = scrubber.scrub_with_pseudonymizer(tactic, pseudo);
        *tactic = clean;
        merge_counts(counts, &c);
    }
    if let Some(tid) = &mut ev.trace_id {
        let (clean, c) = scrubber.scrub_with_pseudonymizer(tid, pseudo);
        *tid = clean;
        merge_counts(counts, &c);
    }
    if let Some(sid) = &mut ev.span_id {
        let (clean, c) = scrubber.scrub_with_pseudonymizer(sid, pseudo);
        *sid = clean;
        merge_counts(counts, &c);
    }
    if let Some(tuple) = &mut ev.network_tuple
        && let Some(flow_id) = &mut tuple.flow_id
    {
        let (clean, c) = scrubber.scrub_with_pseudonymizer(flow_id, pseudo);
        *flow_id = clean;
        merge_counts(counts, &c);
    }
    for ent in &mut ev.entities {
        if !matches!(ent.kind, EntityKind::Host | EntityKind::User)
            && !(ent.kind == EntityKind::FileHash && is_strict_file_hash(&ent.id))
        {
            let (new_id, c1) = scrubber.scrub_with_pseudonymizer(&ent.id, pseudo);
            let (new_lbl, c2) = scrubber.scrub_with_pseudonymizer(&ent.label, pseudo);
            merge_counts(counts, &c1);
            merge_counts(counts, &c2);
            ent.id = new_id;
            ent.label = new_lbl;
        }
        for val in ent.attributes.values_mut() {
            let (clean, c) = scrubber.scrub_with_pseudonymizer(val, pseudo);
            *val = clean;
            merge_counts(counts, &c);
        }
    }
    if let Some(pctx) = &mut ev.process_ctx {
        let (exe, c1) = scrubber.scrub_with_pseudonymizer(&pctx.exe, pseudo);
        pctx.exe = exe;
        merge_counts(counts, &c1);
        if let Some(cmd) = &mut pctx.cmdline {
            let (clean_cmd, c2) = scrubber.scrub_with_pseudonymizer(cmd, pseudo);
            *cmd = clean_cmd;
            merge_counts(counts, &c2);
        }
    }
    ev.recompute_integrity()?;
    Ok(())
}

fn scrub_entity_ref(
    ent: &mut EntityRef,
    scrubber: &SecretScrubber,
    pseudo: &mut SessionPseudonymizer,
    counts: &mut RedactionCounts,
) {
    match ent.kind {
        EntityKind::Host => {
            let tag = pseudo.pseudonymize(PseudonymKind::Host, &ent.id);
            ent.id = tag.clone();
            ent.label = tag;
            counts.hosts_pseudonymized += 1;
        }
        EntityKind::User => {
            let tag = pseudo.pseudonymize(PseudonymKind::User, &ent.id);
            ent.id = tag.clone();
            ent.label = tag;
            counts.users_scrubbed += 1;
        }
        EntityKind::Ip => {
            if let Ok(ip) = ent.id.trim().parse::<std::net::IpAddr>()
                && is_internal_ip(ip)
            {
                let tag = pseudo.pseudonymize(PseudonymKind::InternalIp, &ip.to_string());
                ent.id = tag.clone();
                ent.label = tag;
                counts.ips_pseudonymized += 1;
            } else {
                let (new_id, c1) = scrubber.scrub_with_pseudonymizer(&ent.id, pseudo);
                let (new_lbl, c2) = scrubber.scrub_with_pseudonymizer(&ent.label, pseudo);
                merge_counts(counts, &c1);
                merge_counts(counts, &c2);
                ent.id = new_id;
                ent.label = new_lbl;
            }
        }
        EntityKind::FileHash => {
            if !is_strict_file_hash(&ent.id) {
                let (new_id, c1) = scrubber.scrub_with_pseudonymizer(&ent.id, pseudo);
                merge_counts(counts, &c1);
                ent.id = if is_strict_file_hash(&new_id) || new_id.starts_with("[REDACTED:") {
                    new_id
                } else {
                    counts.secrets_scrubbed += 1;
                    "[REDACTED:NON_HEX_FILE_HASH]".to_owned()
                };
            }
            if !is_strict_file_hash(&ent.label) {
                let (new_lbl, c2) = scrubber.scrub_with_pseudonymizer(&ent.label, pseudo);
                merge_counts(counts, &c2);
                ent.label = new_lbl;
            }
        }
        _ => {
            let (new_id, c1) = scrubber.scrub_with_pseudonymizer(&ent.id, pseudo);
            let (new_lbl, c2) = scrubber.scrub_with_pseudonymizer(&ent.label, pseudo);
            merge_counts(counts, &c1);
            merge_counts(counts, &c2);
            ent.id = new_id;
            ent.label = new_lbl;
        }
    }
    for val in ent.attributes.values_mut() {
        let (clean, c) = scrubber.scrub_with_pseudonymizer(val, pseudo);
        *val = clean;
        merge_counts(counts, &c);
    }
}

fn scrub_graph_report(
    report: &GraphAnomalyReport,
    scrubber: &SecretScrubber,
    pseudo: &mut SessionPseudonymizer,
    counts: &mut RedactionCounts,
) -> GraphAnomalyReport {
    let mut out = report.clone();
    let mut id_remap = std::collections::HashMap::new();
    for node in &mut out.snapshot.nodes {
        let orig_id = node.id.clone();
        scrub_entity_ref(node, scrubber, pseudo, counts);
        id_remap.insert(orig_id, node.id.clone());
    }

    if let Some(root) = &mut out.snapshot.root_entity {
        if let Some(mapped) = id_remap.get(&root.id) {
            root.id = mapped.clone();
            root.label = mapped.clone();
            for val in root.attributes.values_mut() {
                let (clean, c) = scrubber.scrub_with_pseudonymizer(val, pseudo);
                *val = clean;
                merge_counts(counts, &c);
            }
        } else {
            scrub_entity_ref(root, scrubber, pseudo, counts);
        }
    }

    for edge in &mut out.snapshot.edges {
        if let Some(m) = id_remap.get(&edge.from_id) {
            edge.from_id = m.clone();
        } else {
            let (s, c) = scrubber.scrub_with_pseudonymizer(&edge.from_id, pseudo);
            edge.from_id = s;
            merge_counts(counts, &c);
        }
        if let Some(m) = id_remap.get(&edge.to_id) {
            edge.to_id = m.clone();
        } else {
            let (s, c) = scrubber.scrub_with_pseudonymizer(&edge.to_id, pseudo);
            edge.to_id = s;
            merge_counts(counts, &c);
        }
    }

    for target in &mut out.vector.beaconing_targets {
        let (s, c) = scrubber.scrub_with_pseudonymizer(target, pseudo);
        *target = s;
        merge_counts(counts, &c);
    }

    for reason in &mut out.floor_reasons {
        let (s, c) = scrubber.scrub_with_pseudonymizer(reason, pseudo);
        *reason = s;
        merge_counts(counts, &c);
    }

    out
}

fn merge_counts(dst: &mut RedactionCounts, src: &RedactionCounts) {
    dst.secrets_scrubbed += src.secrets_scrubbed;
    dst.hosts_pseudonymized += src.hosts_pseudonymized;
    dst.ips_pseudonymized += src.ips_pseudonymized;
    dst.users_scrubbed += src.users_scrubbed;
    dst.raw_blobs_excluded += src.raw_blobs_excluded;
}
