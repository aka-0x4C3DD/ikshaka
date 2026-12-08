use std::collections::{HashMap, VecDeque};

use chrono::{DateTime, TimeDelta, Utc};
use ikshaka_core::{
    ApprovalRequest, ApprovalScope, ApprovalTicket, ChatboardHub, ChatboardPost, CoreError,
    EntityKind, EventEnvelope, IocWatchlistProposal, PostProvenance, Severity, WatchlistAction,
    canonical_json_sha256, validate_human_operator_id,
};
use ikshaka_policy::PolicyApprovalGate;
use ikshaka_storage::{SqliteStore, WatchlistEntry};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::TriageError;

/// Deterministic decision produced by [`PreFilter`] prior to Stage 1 `/v1/systemone` dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreFilterDecision {
    ForwardToSystem1 {
        reason: String,
        matched_watchlist: bool,
    },
    SuppressBenignNoise {
        reason: String,
    },
    Deduplicated {
        key: String,
    },
}

/// Configuration for deterministic noise suppression and deduplication in [`PreFilter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreFilterConfig {
    pub dedup_window_secs: u64,
    pub max_dedup_keys: usize,
    pub suppress_info_without_watchlist: bool,
}

impl Default for PreFilterConfig {
    fn default() -> Self {
        Self {
            dedup_window_secs: 60,
            max_dedup_keys: 4_096,
            suppress_info_without_watchlist: true,
        }
    }
}

/// Deterministic Stage 1 pre-filter enforcing asymmetric Chatboard watchlists and bounded dedup.
#[derive(Debug)]
pub struct PreFilter {
    config: PreFilterConfig,
    seen_order: VecDeque<String>,
    seen_at: HashMap<String, DateTime<Utc>>,
}

impl Default for PreFilter {
    fn default() -> Self {
        Self::new(PreFilterConfig::default())
    }
}

impl PreFilter {
    /// Creates a `PreFilter` configured with `config`.
    pub fn new(config: PreFilterConfig) -> Self {
        Self {
            config,
            seen_order: VecDeque::new(),
            seen_at: HashMap::new(),
        }
    }

    /// Evaluates a single `EventEnvelope` against active `WatchlistEntry` rows and dedup history.
    pub fn evaluate_event(
        &mut self,
        event: &EventEnvelope,
        watchlist: &[WatchlistEntry],
        now: DateTime<Utc>,
    ) -> PreFilterDecision {
        // 1. Asymmetric watchlist evaluation: AddTightening always forwards; SuppressOrWhitelist
        // applies ONLY if a human ApprovalTicket is recorded AND severity < High.
        let mut tightening_hit = false;
        let mut approved_suppression_hit = false;

        for entry in watchlist {
            if entry.expires_at <= now || !matches_watchlist_entry(event, entry) {
                continue;
            }
            match entry.action {
                WatchlistAction::AddTightening => {
                    tightening_hit = true;
                }
                WatchlistAction::SuppressOrWhitelist => {
                    if entry.approval_ticket_id.is_some() && event.severity < Severity::High {
                        approved_suppression_hit = true;
                    }
                }
            }
        }

        if tightening_hit {
            return PreFilterDecision::ForwardToSystem1 {
                reason: "matched active tightening IoC watchlist entry".to_owned(),
                matched_watchlist: true,
            };
        }

        // High/Critical events ALWAYS forward to Stage 1 regardless of suppression/dedup.
        if event.severity >= Severity::High {
            return PreFilterDecision::ForwardToSystem1 {
                reason: "high or critical severity alert".to_owned(),
                matched_watchlist: false,
            };
        }

        if approved_suppression_hit {
            return PreFilterDecision::SuppressBenignNoise {
                reason: "matched human-approved watchlist suppression entry".to_owned(),
            };
        }

        if self.config.suppress_info_without_watchlist
            && event.severity == Severity::Info
            && !has_anomaly_signal(event)
        {
            return PreFilterDecision::SuppressBenignNoise {
                reason: "baseline Info telemetry without anomaly indicators or watchlist hit"
                    .to_owned(),
            };
        }

        // 2. Bounded deduplication for repetitive Info/Low/Medium bursts, preserving first-seen keys.
        let dedup_key = build_dedup_key(event);
        if self.config.dedup_window_secs > 0 {
            let dedup_window =
                TimeDelta::seconds(i64::try_from(self.config.dedup_window_secs).unwrap_or(60));
            if let Some(&prev_ts) = self.seen_at.get(&dedup_key)
                && (event.ingest_ts - prev_ts).abs() < dedup_window
            {
                return PreFilterDecision::Deduplicated { key: dedup_key };
            }
        }

        self.record_dedup_key(dedup_key, event.ingest_ts);
        PreFilterDecision::ForwardToSystem1 {
            reason: "candidate anomaly event".to_owned(),
            matched_watchlist: false,
        }
    }

    /// Filters a batch of events, returning `(forwarded_events, decisions)`.
    pub fn filter_batch(
        &mut self,
        events: &[EventEnvelope],
        watchlist: &[WatchlistEntry],
        now: DateTime<Utc>,
    ) -> (Vec<EventEnvelope>, Vec<PreFilterDecision>) {
        let mut forwarded = Vec::new();
        let mut decisions = Vec::with_capacity(events.len());
        for ev in events {
            let decision = self.evaluate_event(ev, watchlist, now);
            if matches!(decision, PreFilterDecision::ForwardToSystem1 { .. }) {
                forwarded.push(ev.clone());
            }
            decisions.push(decision);
        }
        (forwarded, decisions)
    }

    fn record_dedup_key(&mut self, key: String, ts: DateTime<Utc>) {
        if let Some(prev) = self.seen_at.get_mut(&key) {
            *prev = (*prev).max(ts);
            return;
        }
        while self.seen_order.len() >= self.config.max_dedup_keys.max(1) {
            if let Some(evicted) = self.seen_order.pop_front() {
                self.seen_at.remove(&evicted);
            }
        }
        self.seen_order.push_back(key.clone());
        self.seen_at.insert(key, ts);
    }
}

/// Applies an asymmetric IoC watchlist proposal under full `PolicyApprovalGate` + `SqliteStore` governance.
///
/// - `AddTightening` applies directly within `SqliteStore` TTL and active-entry cardinality caps.
/// - `SuppressOrWhitelist` fails closed unless a valid `ApprovalRequest` and human `AllowOnce`
///   `ApprovalTicket` are provided AND atomically consumed in BOTH `PolicyApprovalGate::consume_ticket`
///   (preventing cross-gate reuse) and `SqliteStore::apply_watchlist_proposal`.
/// - Optionally logs an immutable provenance `ChatboardPost` via `chatboard`.
pub async fn apply_watchlist_proposal_governed(
    proposal: &IocWatchlistProposal,
    request: Option<&ApprovalRequest>,
    ticket: Option<&ApprovalTicket>,
    gate: &PolicyApprovalGate,
    sqlite: &SqliteStore,
    chatboard: Option<&dyn ChatboardHub>,
    now: DateTime<Utc>,
) -> Result<WatchlistEntry, TriageError> {
    if proposal.indicator_value.trim().is_empty() {
        return Err(TriageError::Validation {
            field: "indicator_value".to_owned(),
            reason: "watchlist indicator_value must not be empty".to_owned(),
        });
    }
    if proposal.reason.trim().is_empty() {
        return Err(TriageError::Validation {
            field: "reason".to_owned(),
            reason: "watchlist reason must not be empty".to_owned(),
        });
    }
    if proposal.ttl_secs == 0 {
        return Err(TriageError::Validation {
            field: "ttl_secs".to_owned(),
            reason: "watchlist ttl_secs must be positive".to_owned(),
        });
    }

    let entry = if proposal.requires_human_approval() {
        gate.sync_kill_switch()?;
        let req = request.ok_or_else(|| CoreError::ApprovalDenied {
            reason: "ApprovalRequest required for watchlist suppression or whitelisting".to_owned(),
        })?;
        let tick = ticket.ok_or_else(|| CoreError::ApprovalDenied {
            reason: "human AllowOnce ApprovalTicket required for watchlist suppression".to_owned(),
        })?;

        verify_governed_suppression_binding(proposal, req, tick, now)?;
        gate.consume_ticket(req, tick).await?;
        sqlite.apply_watchlist_proposal(proposal, Some(tick), now)?
    } else {
        sqlite.apply_watchlist_proposal(proposal, None, now)?
    };

    if let Some(hub) = chatboard {
        let provenance = if entry.action == WatchlistAction::SuppressOrWhitelist {
            PostProvenance::Human
        } else {
            entry.proposed_by
        };
        let post = ChatboardPost {
            post_id: Uuid::now_v7(),
            created_at: now,
            provenance,
            source_label: format!("stage1:watchlist:{:?}", entry.action),
            title: format!("Watchlist {:?}: {}", entry.action, entry.indicator_value),
            body: format!(
                "indicator={:?}:{} ttl_secs={} reason={} ticket={:?}",
                entry.indicator_kind,
                entry.indicator_value,
                entry.ttl_secs,
                entry.reason,
                entry.approval_ticket_id
            ),
            iocs: vec![entry.indicator_value.clone()],
            referenced_events: Vec::new(),
        };
        hub.post(post).await?;
    }

    Ok(entry)
}

fn verify_governed_suppression_binding(
    proposal: &IocWatchlistProposal,
    request: &ApprovalRequest,
    ticket: &ApprovalTicket,
    now: DateTime<Utc>,
) -> Result<(), TriageError> {
    if !matches!(ticket.scope, ApprovalScope::AllowOnce) {
        return Err(CoreError::ApprovalDenied {
            reason: "watchlist suppression requires ApprovalScope::AllowOnce".to_owned(),
        }
        .into());
    }
    validate_human_operator_id(&ticket.operator_id)?;
    if now > ticket.expiry_utc || now > request.expires_at {
        return Err(CoreError::ApprovalExpired.into());
    }
    if let Some(id) = proposal.approval_ticket_id
        && id != ticket.ticket_id
    {
        return Err(CoreError::TicketMismatch {
            reason: "proposal approval_ticket_id does not match ticket".to_owned(),
        }
        .into());
    }
    if !is_watchlist_suppression_op(&request.operation_kind)
        || !is_watchlist_suppression_op(&ticket.operation_kind)
    {
        return Err(CoreError::TicketMismatch {
            reason: format!(
                "operation `{}` does not authorize watchlist suppression",
                ticket.operation_kind
            ),
        }
        .into());
    }
    if request.target != proposal.indicator_value {
        return Err(CoreError::TicketMismatch {
            reason: "request target does not match watchlist indicator".to_owned(),
        }
        .into());
    }
    let expected_digest = canonical_json_sha256(&proposal.canonical_approval_arguments())?;
    if request.canonical_arguments_digest != expected_digest {
        return Err(CoreError::TicketMismatch {
            reason: "request canonical_arguments_digest does not match watchlist proposal"
                .to_owned(),
        }
        .into());
    }
    ticket.verify_binding(request, now)?;
    Ok(())
}

fn is_watchlist_suppression_op(op: &str) -> bool {
    matches!(
        op.to_ascii_lowercase().as_str(),
        "watchlist.suppress" | "watchlist.whitelist" | "watchlist_suppress" | "watchlist_whitelist"
    )
}

fn matches_watchlist_entry(event: &EventEnvelope, entry: &WatchlistEntry) -> bool {
    if event.entities.iter().any(|ent| {
        ent.kind == entry.indicator_kind && ent.id.eq_ignore_ascii_case(&entry.indicator_value)
    }) {
        return true;
    }
    match entry.indicator_kind {
        EntityKind::Host => event
            .host_id
            .as_ref()
            .is_some_and(|h| h.eq_ignore_ascii_case(&entry.indicator_value)),
        EntityKind::Ip => event.network_tuple.as_ref().is_some_and(|nt| {
            nt.src_ip
                .to_string()
                .eq_ignore_ascii_case(&entry.indicator_value)
                || nt
                    .dst_ip
                    .to_string()
                    .eq_ignore_ascii_case(&entry.indicator_value)
        }),
        EntityKind::FileHash => event
            .process_ctx
            .as_ref()
            .and_then(|p| p.sha256.as_ref())
            .is_some_and(|h| h.eq_ignore_ascii_case(&entry.indicator_value)),
        _ => false,
    }
}

fn has_anomaly_signal(event: &EventEnvelope) -> bool {
    !event.mitre_tactics.is_empty() || event.entities.iter().any(|e| e.kind == EntityKind::Rule)
}

fn build_dedup_key(event: &EventEnvelope) -> String {
    let host = event.host_id.as_deref().unwrap_or("-");
    let tuple = event
        .network_tuple
        .as_ref()
        .map(|t| format!("{}:{}:{}", t.src_ip, t.dst_ip, t.dst_port))
        .unwrap_or_else(|| "-".to_owned());
    let exe = event
        .process_ctx
        .as_ref()
        .map(|p| p.exe.as_str())
        .unwrap_or("-");

    let rules = sorted_entity_ids(event, EntityKind::Rule);
    let domains = sorted_entity_ids(event, EntityKind::Domain);
    let hashes = sorted_entity_ids(event, EntityKind::FileHash);
    let mut tactics: Vec<&str> = event.mitre_tactics.iter().map(String::as_str).collect();
    tactics.sort_unstable();

    format!(
        "{:?}|{}|{:?}|{}|{}|{}|{}|{}|{}",
        event.source_kind,
        host,
        event.severity,
        tuple,
        exe,
        rules.join(","),
        domains.join(","),
        hashes.join(","),
        tactics.join(",")
    )
}

fn sorted_entity_ids(event: &EventEnvelope, kind: EntityKind) -> Vec<&str> {
    let mut ids: Vec<&str> = event
        .entities
        .iter()
        .filter(|e| e.kind == kind)
        .map(|e| e.id.as_str())
        .collect();
    ids.sort_unstable();
    ids
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr};

    use ikshaka_core::{EntityRef, EventEnvelopeInput, NetworkTuple, RedactionState, SourceKind};

    use super::*;

    fn test_ev(
        severity: Severity,
        dst_ip: Ipv4Addr,
        domain: Option<&str>,
        tactics: Vec<String>,
        ts: DateTime<Utc>,
    ) -> EventEnvelope {
        let mut entities = vec![EntityRef {
            kind: EntityKind::Host,
            id: "host-a".to_owned(),
            label: "host-a".to_owned(),
            attributes: BTreeMap::new(),
        }];
        if let Some(dom) = domain {
            entities.push(EntityRef {
                kind: EntityKind::Domain,
                id: dom.to_owned(),
                label: dom.to_owned(),
                attributes: BTreeMap::new(),
            });
        }
        EventEnvelope::new(EventEnvelopeInput {
            ingest_ts: ts,
            source_ts: ts,
            source_kind: SourceKind::Zeek,
            source_instance: "zeek-01".to_owned(),
            host_id: Some("host-a".to_owned()),
            tenant_scope: "prod".to_owned(),
            severity,
            confidence: 0.8,
            entities,
            network_tuple: Some(NetworkTuple {
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)),
                src_port: 40000,
                dst_ip: IpAddr::V4(dst_ip),
                dst_port: 443,
                proto: "tcp".to_owned(),
                flow_id: None,
            }),
            process_ctx: None,
            mitre_tactics: tactics,
            raw_ref: None,
            trace_id: None,
            span_id: None,
            redaction_state: RedactionState::RawLocal,
        })
        .unwrap()
    }

    #[test]
    fn info_burst_with_dedup_enabled_achieves_over_100x_reduction_and_preserves_novel_domain() {
        let now = Utc::now();
        let mut pf = PreFilter::new(PreFilterConfig {
            dedup_window_secs: 60,
            max_dedup_keys: 64,
            suppress_info_without_watchlist: false,
        });

        let mut forwarded = 0usize;
        for i in 0..200_i64 {
            let ev = test_ev(
                Severity::Info,
                Ipv4Addr::new(93, 184, 216, 34),
                Some("cdn.example"),
                Vec::new(),
                now + TimeDelta::milliseconds(i),
            );
            if matches!(
                pf.evaluate_event(&ev, &[], now),
                PreFilterDecision::ForwardToSystem1 { .. }
            ) {
                forwarded += 1;
            }
        }
        assert_eq!(forwarded, 1);

        // Novel domain on same host/IP must still pass as a first-seen anomaly
        let novel = test_ev(
            Severity::Info,
            Ipv4Addr::new(93, 184, 216, 34),
            Some("novel-c2.invalid"),
            Vec::new(),
            now + TimeDelta::seconds(1),
        );
        assert!(matches!(
            pf.evaluate_event(&novel, &[], now),
            PreFilterDecision::ForwardToSystem1 { .. }
        ));
    }

    #[test]
    fn network_tuple_ip_matches_watchlist_without_explicit_ip_entity() {
        let now = Utc::now();
        let entry = WatchlistEntry {
            proposal_id: Uuid::now_v7(),
            proposed_by: PostProvenance::Stage2,
            action: WatchlistAction::AddTightening,
            indicator_kind: EntityKind::Ip,
            indicator_value: "198.51.100.77".to_owned(),
            ttl_secs: 600,
            created_at: now,
            expires_at: now + TimeDelta::minutes(10),
            reason: "c2 ip".to_owned(),
            approval_ticket_id: None,
        };
        let ev = test_ev(
            Severity::Info,
            Ipv4Addr::new(198, 51, 100, 77),
            None,
            Vec::new(),
            now,
        );
        let mut pf = PreFilter::default();
        assert!(matches!(
            pf.evaluate_event(&ev, &[entry], now),
            PreFilterDecision::ForwardToSystem1 {
                matched_watchlist: true,
                ..
            }
        ));
    }
}
