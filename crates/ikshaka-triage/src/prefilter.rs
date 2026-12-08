use std::collections::{HashMap, VecDeque};

use chrono::{DateTime, TimeDelta, Utc};
use ikshaka_core::{EventEnvelope, Severity, WatchlistAction};
use ikshaka_storage::WatchlistEntry;
use serde::{Deserialize, Serialize};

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
            if entry.expires_at <= now {
                continue;
            }
            let matches_entity = event.entities.iter().any(|ent| {
                ent.kind == entry.indicator_kind
                    && ent.id.eq_ignore_ascii_case(&entry.indicator_value)
            }) || event
                .host_id
                .as_ref()
                .is_some_and(|h| h.eq_ignore_ascii_case(&entry.indicator_value));

            if !matches_entity {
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
            && event.mitre_tactics.is_empty()
        {
            return PreFilterDecision::SuppressBenignNoise {
                reason: "baseline Info telemetry without MITRE tactics or watchlist hit".to_owned(),
            };
        }

        // 2. Bounded deduplication for repetitive Low/Medium noise.
        let dedup_key = build_dedup_key(event);
        let dedup_window =
            TimeDelta::seconds(i64::try_from(self.config.dedup_window_secs).unwrap_or(60));
        if let Some(&prev_ts) = self.seen_at.get(&dedup_key)
            && event.ingest_ts - prev_ts < dedup_window
        {
            return PreFilterDecision::Deduplicated { key: dedup_key };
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
        if !self.seen_at.contains_key(&key) {
            while self.seen_order.len() >= self.config.max_dedup_keys.max(1) {
                if let Some(evicted) = self.seen_order.pop_front() {
                    self.seen_at.remove(&evicted);
                }
            }
            self.seen_order.push_back(key.clone());
        }
        self.seen_at.insert(key, ts);
    }
}

fn build_dedup_key(event: &EventEnvelope) -> String {
    let host = event.host_id.as_deref().unwrap_or("-");
    let tuple = event
        .network_tuple
        .as_ref()
        .map(|t| format!("{}:{}:{}", t.src_ip, t.dst_ip, t.dst_port))
        .unwrap_or_else(|| "-".to_owned());
    let mut rules: Vec<&str> = event
        .entities
        .iter()
        .filter(|e| e.kind == ikshaka_core::EntityKind::Rule)
        .map(|e| e.id.as_str())
        .collect();
    rules.sort_unstable();
    format!(
        "{:?}|{}|{:?}|{}|{}",
        event.source_kind,
        host,
        event.severity,
        tuple,
        rules.join(",")
    )
}
