use ikshaka_core::{
    EntityKind, EventEnvelope, RedactionCounts, RedactionState, Severity, sha256_hex,
};
use ikshaka_graph::GraphAnomalyReport;
use ikshaka_policy::{
    HybridEgressGate, PseudonymKind, SecretScrubber, SessionPseudonymizer,
    frame_untrusted_telemetry, verify_no_residual_leaks,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::error::TriageError;
use crate::profile::System1EndpointProfile;

/// Conservative upper-bound token estimator (`~3 chars / token + framing margin`) so Stage 1
/// requests never exceed fail-closed endpoint limits (`<=4k` SemIf, `<=6k` Kev<=9B, `<=48k` 27B/Jev).
pub fn estimate_tokens(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    let char_est = text.chars().count().div_ceil(3);
    let word_est = text.split_whitespace().count();
    char_est.max(word_est) + 24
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
#[derive(Debug, Default, Clone)]
pub struct WindowCondenser {
    pub max_events_per_window: usize,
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
        profile.validate()?;

        let requires_scrub = profile.must_scrub_pii();
        let mut counts = RedactionCounts::default();
        let mut raw_refs_stripped = 0usize;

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

            let mut out_events = Vec::with_capacity(events.len());
            for ev in events {
                if ev.raw_ref.is_some() {
                    raw_refs_stripped += 1;
                }
                let (scrubbed, c) = gate.prepare_envelope_for_hybrid(ev, pseudo)?;
                gate.validate_hybrid_envelope_egress(&scrubbed)?;
                merge_counts(&mut counts, &c);
                out_events.push(scrubbed);
            }

            let scrubbed_report = scrub_graph_report(report, pseudo, &mut counts);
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
                if stripped.raw_ref.take().is_some() {
                    raw_refs_stripped += 1;
                    counts.raw_blobs_excluded += 1;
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
        ranked_events.truncate(self.max_events_per_window);

        let graph_header = serde_json::to_string(&json!({
            "snapshot_id": sanitized_report.snapshot.snapshot_id,
            "composite_score": sanitized_report.composite_score,
            "non_benign_floor": sanitized_report.non_benign_floor,
            "floor_reasons": sanitized_report.floor_reasons,
            "vector": sanitized_report.vector,
            "node_count": sanitized_report.snapshot.nodes.len(),
            "edge_count": sanitized_report.snapshot.edges.len(),
            "nodes": sanitized_report.snapshot.nodes.iter().take(24).map(|n| (&n.kind, &n.id)).collect::<Vec<_>>(),
            "edges": sanitized_report.snapshot.edges.iter().take(24).map(|e| (&e.from_id, &e.relation, &e.to_id, e.event_count)).collect::<Vec<_>>(),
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

        let mut running_payload = header_block.clone();
        for ev in &ranked_events {
            max_severity = max_severity.max(ev.severity);
            let ev_summary = serde_json::to_string(&json!({
                "source_kind": ev.source_kind,
                "source_instance": ev.source_instance,
                "host_id": ev.host_id,
                "severity": ev.severity,
                "confidence": ev.confidence,
                "mitre_tactics": ev.mitre_tactics,
                "entities": ev.entities.iter().take(12).map(|e| (&e.kind, &e.id)).collect::<Vec<_>>(),
                "network_tuple": ev.network_tuple,
                "process_exe": ev.process_ctx.as_ref().map(|p| &p.exe),
            }))?;
            let framed_ev = frame_untrusted_telemetry(
                &ev.source_instance,
                &ev.event_id.to_string(),
                &ev_summary,
            );
            let candidate = format!("{running_payload}\n{framed_ev}");
            if estimate_tokens(&candidate) <= profile.max_tokens {
                running_payload = candidate;
                included_ids.push(ev.event_id);
            }
        }

        if requires_scrub {
            verify_no_residual_leaks(&running_payload)?;
        }

        let estimated_tokens = estimate_tokens(&running_payload);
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

fn scrub_graph_report(
    report: &GraphAnomalyReport,
    pseudo: &mut SessionPseudonymizer,
    counts: &mut RedactionCounts,
) -> GraphAnomalyReport {
    let mut scrubber = SecretScrubber::default();
    for node in &report.snapshot.nodes {
        match node.kind {
            EntityKind::Host => {
                scrubber.add_internal_host(&node.id);
                scrubber.add_internal_host(&node.label);
            }
            EntityKind::User => {
                scrubber.add_user(&node.id);
                scrubber.add_user(&node.label);
            }
            _ => {}
        }
    }

    let mut out = report.clone();
    let mut id_remap = std::collections::HashMap::new();
    for node in &mut out.snapshot.nodes {
        let orig_id = node.id.clone();
        match node.kind {
            EntityKind::Host => {
                let tag = pseudo.pseudonymize(PseudonymKind::Host, &node.id);
                node.id = tag.clone();
                node.label = tag.clone();
                counts.hosts_pseudonymized += 1;
                id_remap.insert(orig_id, tag);
            }
            EntityKind::User => {
                let tag = pseudo.pseudonymize(PseudonymKind::User, &node.id);
                node.id = tag.clone();
                node.label = tag.clone();
                counts.users_scrubbed += 1;
                id_remap.insert(orig_id, tag);
            }
            _ => {
                let (new_id, c1) = scrubber.scrub_with_pseudonymizer(&node.id, pseudo);
                let (new_lbl, c2) = scrubber.scrub_with_pseudonymizer(&node.label, pseudo);
                merge_counts(counts, &c1);
                merge_counts(counts, &c2);
                node.id = new_id.clone();
                node.label = new_lbl;
                id_remap.insert(orig_id, new_id);
            }
        }
        for val in node.attributes.values_mut() {
            let (clean, c) = scrubber.scrub_with_pseudonymizer(val, pseudo);
            *val = clean;
            merge_counts(counts, &c);
        }
    }

    if let Some(root) = &mut out.snapshot.root_entity
        && let Some(mapped) = id_remap.get(&root.id)
    {
        root.id = mapped.clone();
        root.label = mapped.clone();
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

    out
}

fn merge_counts(dst: &mut RedactionCounts, src: &RedactionCounts) {
    dst.secrets_scrubbed += src.secrets_scrubbed;
    dst.hosts_pseudonymized += src.hosts_pseudonymized;
    dst.ips_pseudonymized += src.ips_pseudonymized;
    dst.users_scrubbed += src.users_scrubbed;
    dst.raw_blobs_excluded += src.raw_blobs_excluded;
}
