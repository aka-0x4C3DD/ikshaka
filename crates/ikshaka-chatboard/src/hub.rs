use std::collections::VecDeque;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use ikshaka_bus::PriorityEventBus;
use ikshaka_core::{
    ApprovalGate, ApprovalRequest, ApprovalScope, ApprovalTicket, BlastRadiusTier, BoxFuture,
    ChatboardHub, ChatboardPost, CoreError, IocWatchlistProposal, KillSwitch, PostProvenance,
    WatchlistAction, canonical_json_sha256, validate_human_operator_id,
};
use ikshaka_policy::{
    AtomicKillSwitch, PolicyApprovalGate, ProtectedAssets, frame_untrusted_rss,
    strip_ansi_and_control,
};
use ikshaka_storage::{AuditPayload, SqliteStore, WatchlistEntry};
use uuid::Uuid;

use crate::{ChatboardError, publish_post_to_bus};

/// Upper bound (bytes) on `ChatboardPost::title`.
pub const MAX_POST_TITLE_BYTES: usize = 512;

/// Upper bound (bytes) on `ChatboardPost::body`.
pub const MAX_POST_BODY_BYTES: usize = 64 * 1024;

/// Upper bound on IoC entries attached to a single `ChatboardPost`.
pub const MAX_POST_IOCS: usize = 128;

/// Upper bound on `ChatboardHub::search` result count.
pub const MAX_SEARCH_LIMIT: usize = 256;

/// Upper bound (bytes) on `ChatboardHub::search` query strings.
pub const MAX_SEARCH_QUERY_BYTES: usize = 1024;

/// Upper bound (bytes) on `IocWatchlistProposal::indicator_value`.
pub const MAX_WATCHLIST_INDICATOR_BYTES: usize = 512;

/// Upper bound (bytes) on `IocWatchlistProposal::reason`.
pub const MAX_WATCHLIST_REASON_BYTES: usize = 2048;

/// Default rolling rate-limit window (seconds) for `AddTightening` watchlist proposals.
pub const DEFAULT_WATCHLIST_RATE_WINDOW_SECS: u64 = 60;

/// Default maximum `AddTightening` watchlist proposals permitted per rolling window.
pub const DEFAULT_WATCHLIST_RATE_MAX_CALLS: usize = 32;

/// SQLite WAL + FTS5 backed [`ChatboardHub`] enforcing immutable provenance tags,
/// `<untrusted_rss>` XML framing, ANSI/control stripping, optional `PriorityEventBus` `P1`
/// broadcast, and asymmetric human-gated watchlist governance (`ST1-T1` / `ST2-T1`).
pub struct SqliteChatboardHub {
    sqlite: Arc<SqliteStore>,
    bus: Option<Arc<PriorityEventBus>>,
    approval_gate: Arc<PolicyApprovalGate>,
    kill_switch: Arc<AtomicKillSwitch>,
    protected_assets: ProtectedAssets,
    tightening_window_secs: u64,
    tightening_max_calls: usize,
    tightening_timestamps: Mutex<VecDeque<Instant>>,
}

impl fmt::Debug for SqliteChatboardHub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteChatboardHub")
            .field("sqlite_path", &self.sqlite.path())
            .field("has_bus", &self.bus.is_some())
            .field("active_profile", &self.approval_gate.active_profile())
            .field("kill_switch_tripped", &self.kill_switch.is_tripped())
            .field("tightening_window_secs", &self.tightening_window_secs)
            .field("tightening_max_calls", &self.tightening_max_calls)
            .finish()
    }
}

impl SqliteChatboardHub {
    /// Constructs a new [`SqliteChatboardHub`] with default rolling rate limits (`32` calls / `60s`).
    pub fn new(
        sqlite: Arc<SqliteStore>,
        bus: Option<Arc<PriorityEventBus>>,
        approval_gate: Arc<PolicyApprovalGate>,
        kill_switch: Arc<AtomicKillSwitch>,
        protected_assets: ProtectedAssets,
    ) -> Result<Self, ChatboardError> {
        Ok(Self {
            sqlite,
            bus,
            approval_gate,
            kill_switch,
            protected_assets,
            tightening_window_secs: DEFAULT_WATCHLIST_RATE_WINDOW_SECS,
            tightening_max_calls: DEFAULT_WATCHLIST_RATE_MAX_CALLS,
            tightening_timestamps: Mutex::new(VecDeque::new()),
        })
    }

    /// Configures the rolling window rate limit for `WatchlistAction::AddTightening`.
    pub fn with_tightening_rate_limit(
        mut self,
        window_secs: u64,
        max_calls: usize,
    ) -> Result<Self, ChatboardError> {
        if window_secs == 0 {
            return Err(ChatboardError::Validation {
                field: "window_secs".to_owned(),
                reason: "tightening rate window_secs must be greater than zero".to_owned(),
            });
        }
        if max_calls == 0 {
            return Err(ChatboardError::Validation {
                field: "max_calls".to_owned(),
                reason: "tightening rate max_calls must be greater than zero".to_owned(),
            });
        }
        self.tightening_window_secs = window_secs;
        self.tightening_max_calls = max_calls;
        Ok(self)
    }

    /// Returns currently active (unexpired) watchlist entries from SQLite.
    pub fn active_watchlist(&self) -> Result<Vec<WatchlistEntry>, ChatboardError> {
        self.sqlite
            .active_watchlist(Utc::now())
            .map_err(ChatboardError::from)
    }

    /// Posts an advisory stamped with immutable `PostProvenance::Rss`, automatically XML-escaping
    /// and wrapping `body` inside `<untrusted_rss feed="..." post_id="...">...</untrusted_rss>`.
    pub async fn post_rss(
        &self,
        feed_label: &str,
        title: &str,
        body: &str,
        iocs: Vec<String>,
        referenced_events: Vec<Uuid>,
    ) -> Result<Uuid, ChatboardError> {
        let post = ChatboardPost {
            post_id: Uuid::now_v7(),
            created_at: Utc::now(),
            provenance: PostProvenance::Rss,
            source_label: feed_label.to_owned(),
            title: title.to_owned(),
            body: body.to_owned(),
            iocs,
            referenced_events,
        };
        self.persist_and_broadcast(post, true).await
    }

    /// Posts a Stage 1 summary stamped with immutable `PostProvenance::Stage1`.
    pub async fn post_stage1(
        &self,
        source_label: &str,
        title: &str,
        body: &str,
        iocs: Vec<String>,
        referenced_events: Vec<Uuid>,
    ) -> Result<Uuid, ChatboardError> {
        let post = ChatboardPost {
            post_id: Uuid::now_v7(),
            created_at: Utc::now(),
            provenance: PostProvenance::Stage1,
            source_label: source_label.to_owned(),
            title: title.to_owned(),
            body: body.to_owned(),
            iocs,
            referenced_events,
        };
        self.persist_and_broadcast(post, false).await
    }

    /// Posts a Stage 2 finding stamped with immutable `PostProvenance::Stage2`.
    pub async fn post_stage2(
        &self,
        source_label: &str,
        title: &str,
        body: &str,
        iocs: Vec<String>,
        referenced_events: Vec<Uuid>,
    ) -> Result<Uuid, ChatboardError> {
        let post = ChatboardPost {
            post_id: Uuid::now_v7(),
            created_at: Utc::now(),
            provenance: PostProvenance::Stage2,
            source_label: source_label.to_owned(),
            title: title.to_owned(),
            body: body.to_owned(),
            iocs,
            referenced_events,
        };
        self.persist_and_broadcast(post, false).await
    }

    /// Posts an operator note stamped with immutable `PostProvenance::Human` after verifying
    /// `operator_id` via `validate_human_operator_id`.
    pub async fn post_human(
        &self,
        operator_id: &str,
        title: &str,
        body: &str,
        iocs: Vec<String>,
        referenced_events: Vec<Uuid>,
    ) -> Result<Uuid, ChatboardError> {
        validate_human_operator_id(operator_id)?;
        let clean_op = strip_ansi_and_control(operator_id).trim().to_owned();
        let post = ChatboardPost {
            post_id: Uuid::now_v7(),
            created_at: Utc::now(),
            provenance: PostProvenance::Human,
            source_label: format!("human:{clean_op}"),
            title: title.to_owned(),
            body: body.to_owned(),
            iocs,
            referenced_events,
        };
        self.persist_and_broadcast(post, false).await
    }

    /// Appends an already `<untrusted_rss>`-framed post generated by `RssFeedPoller`
    /// without double-escaping its XML delimiters.
    pub(crate) async fn append_pre_framed_rss_post(
        &self,
        post: ChatboardPost,
    ) -> Result<Uuid, ChatboardError> {
        if post.provenance != PostProvenance::Rss {
            return Err(ChatboardError::Validation {
                field: "provenance".to_owned(),
                reason: "append_pre_framed_rss_post requires PostProvenance::Rss".to_owned(),
            });
        }
        self.persist_and_broadcast(post, false).await
    }

    async fn persist_and_broadcast(
        &self,
        mut post: ChatboardPost,
        frame_rss: bool,
    ) -> Result<Uuid, ChatboardError> {
        post.source_label = strip_ansi_and_control(&post.source_label).trim().to_owned();
        post.title = strip_ansi_and_control(&post.title).trim().to_owned();
        post.body = strip_ansi_and_control(&post.body);
        post.iocs = post
            .iocs
            .into_iter()
            .map(|ioc| strip_ansi_and_control(&ioc).trim().to_owned())
            .filter(|ioc| !ioc.is_empty())
            .collect();

        if post.source_label.is_empty() {
            return Err(ChatboardError::Validation {
                field: "source_label".to_owned(),
                reason: "source_label must not be empty".to_owned(),
            });
        }
        if post.title.is_empty() {
            return Err(ChatboardError::Validation {
                field: "title".to_owned(),
                reason: "title must not be empty".to_owned(),
            });
        }
        if post.body.trim().is_empty() {
            return Err(ChatboardError::Validation {
                field: "body".to_owned(),
                reason: "body must not be empty".to_owned(),
            });
        }
        if post.title.len() > MAX_POST_TITLE_BYTES {
            return Err(ChatboardError::CapacityExceeded {
                resource: "chatboard_post_title_bytes".to_owned(),
                limit: MAX_POST_TITLE_BYTES,
            });
        }
        if post.iocs.len() > MAX_POST_IOCS {
            return Err(ChatboardError::CapacityExceeded {
                resource: "chatboard_post_iocs".to_owned(),
                limit: MAX_POST_IOCS,
            });
        }
        if post.body.len() > MAX_POST_BODY_BYTES {
            return Err(ChatboardError::CapacityExceeded {
                resource: "chatboard_post_body_bytes".to_owned(),
                limit: MAX_POST_BODY_BYTES,
            });
        }

        if post.provenance == PostProvenance::Rss {
            if frame_rss {
                post.body =
                    frame_untrusted_rss(&post.source_label, &post.post_id.to_string(), &post.body);
                if post.body.len() > MAX_POST_BODY_BYTES {
                    return Err(ChatboardError::CapacityExceeded {
                        resource: "chatboard_post_body_bytes".to_owned(),
                        limit: MAX_POST_BODY_BYTES,
                    });
                }
            } else if !post.body.starts_with("<untrusted_rss ")
                || !post.body.ends_with("</untrusted_rss>")
            {
                return Err(ChatboardError::Validation {
                    field: "body".to_owned(),
                    reason: "RSS post body must be framed with <untrusted_rss>".to_owned(),
                });
            }
        }

        let post_id = self.sqlite.append_chatboard_post(&post)?;
        if let Some(bus) = &self.bus {
            publish_post_to_bus(bus, post).await?;
        }
        Ok(post_id)
    }

    fn reserve_tightening_slot(&self, now: Instant) -> Result<(), CoreError> {
        let mut guard = match self.tightening_timestamps.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let window = Duration::from_secs(self.tightening_window_secs);
        while let Some(&front) = guard.front() {
            if now.saturating_duration_since(front) >= window {
                guard.pop_front();
            } else {
                break;
            }
        }
        if guard.len() >= self.tightening_max_calls {
            return Err(CoreError::PolicyViolation {
                rule: "chatboard.watchlist_rate_limit".to_owned(),
                reason: format!(
                    "watchlist tightening rate limit exceeded ({}/{} in {}s)",
                    guard.len(),
                    self.tightening_max_calls,
                    self.tightening_window_secs
                ),
            });
        }
        guard.push_back(now);
        Ok(())
    }
}

impl ChatboardHub for SqliteChatboardHub {
    fn post(&self, post: ChatboardPost) -> BoxFuture<'_, Result<Uuid, CoreError>> {
        Box::pin(async move {
            self.persist_and_broadcast(post, true)
                .await
                .map_err(CoreError::from)
        })
    }

    fn search<'a>(
        &'a self,
        query: &'a str,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<ChatboardPost>, CoreError>> {
        Box::pin(async move {
            let clean = strip_ansi_and_control(query);
            if clean.trim().is_empty() {
                return Err(CoreError::Validation {
                    field: "query".to_owned(),
                    reason: "search query must not be empty".to_owned(),
                });
            }
            if clean.len() > MAX_SEARCH_QUERY_BYTES {
                return Err(CoreError::CapacityExceeded {
                    resource: "chatboard_search_query".to_owned(),
                    limit: MAX_SEARCH_QUERY_BYTES,
                });
            }
            self.sqlite
                .search_chatboard_fts(&clean, limit.min(MAX_SEARCH_LIMIT))
        })
    }

    fn propose_ioc_watchlist<'a>(
        &'a self,
        proposal: IocWatchlistProposal,
        ticket: Option<&'a ApprovalTicket>,
    ) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            if self.kill_switch.is_tripped() {
                return Err(CoreError::KillSwitchActive);
            }
            self.approval_gate.sync_kill_switch()?;

            validate_watchlist_proposal_fields(&proposal)?;
            validate_watchlist_indicator(&proposal.indicator_value, &self.protected_assets)?;

            match proposal.action {
                WatchlistAction::AddTightening => {
                    self.reserve_tightening_slot(Instant::now())?;
                    self.sqlite
                        .apply_watchlist_proposal(&proposal, None, Utc::now())?;
                    Ok(())
                }
                WatchlistAction::SuppressOrWhitelist => {
                    let t = ticket.ok_or_else(|| CoreError::ApprovalDenied {
                        reason: "suppress_or_whitelist requires a Stage 3 human AllowOnce ApprovalTicket"
                            .to_owned(),
                    })?;
                    if !matches!(t.scope, ApprovalScope::AllowOnce) {
                        return Err(CoreError::ApprovalDenied {
                            reason: "watchlist suppression requires ApprovalScope::AllowOnce"
                                .to_owned(),
                        });
                    }
                    validate_human_operator_id(&t.operator_id)?;
                    if !is_watchlist_suppression_op(&t.operation_kind) {
                        return Err(CoreError::TicketMismatch {
                            reason: format!(
                                "ticket operation_kind `{}` does not authorize watchlist suppression",
                                t.operation_kind
                            ),
                        });
                    }
                    if let Some(id) = proposal.approval_ticket_id
                        && id != t.ticket_id
                    {
                        return Err(CoreError::TicketMismatch {
                            reason: "proposal approval_ticket_id mismatch".to_owned(),
                        });
                    }
                    if t.expiry_utc < t.issued_at {
                        return Err(CoreError::Validation {
                            field: "expiry_utc".to_owned(),
                            reason: "ticket expiry_utc precedes issued_at".to_owned(),
                        });
                    }

                    let canonical_arguments = proposal.canonical_approval_arguments();
                    let canonical_arguments_digest = canonical_json_sha256(&canonical_arguments)?;
                    let expected_req = ApprovalRequest {
                        request_id: t.request_id,
                        operation_kind: t.operation_kind.clone(),
                        canonical_arguments,
                        canonical_arguments_digest,
                        target: proposal.indicator_value.clone(),
                        session_id: t.session_id.clone(),
                        artifact_sha256: None,
                        blast_radius: BlastRadiusTier::HighImpact,
                        rollback_plan: "Revert watchlist entry via Stage 3 human operator"
                            .to_owned(),
                        active_profile: self.approval_gate.active_profile(),
                        untrusted_rationale: None,
                        requested_at: t.issued_at,
                        expires_at: t.expiry_utc,
                    };

                    self.approval_gate.consume_ticket_sync(&expected_req, t)?;
                    self.sqlite
                        .apply_watchlist_proposal(&proposal, Some(t), Utc::now())?;
                    self.sqlite
                        .append_audit_entry(&AuditPayload::ApprovalTicket(t.clone()))?;
                    Ok(())
                }
            }
        })
    }
}

fn validate_watchlist_proposal_fields(proposal: &IocWatchlistProposal) -> Result<(), CoreError> {
    if proposal.indicator_value.trim().is_empty()
        || proposal
            .indicator_value
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(CoreError::Validation {
            field: "indicator_value".to_owned(),
            reason: "indicator_value must be non-empty and free of whitespace/control chars"
                .to_owned(),
        });
    }
    if proposal.indicator_value.len() > MAX_WATCHLIST_INDICATOR_BYTES {
        return Err(CoreError::CapacityExceeded {
            resource: "watchlist_indicator_bytes".to_owned(),
            limit: MAX_WATCHLIST_INDICATOR_BYTES,
        });
    }
    if proposal.reason.trim().is_empty() || proposal.reason.chars().any(char::is_control) {
        return Err(CoreError::Validation {
            field: "reason".to_owned(),
            reason: "reason must be non-empty and free of control chars".to_owned(),
        });
    }
    if proposal.reason.len() > MAX_WATCHLIST_REASON_BYTES {
        return Err(CoreError::CapacityExceeded {
            resource: "watchlist_reason_bytes".to_owned(),
            limit: MAX_WATCHLIST_REASON_BYTES,
        });
    }
    if proposal.ttl_secs == 0 {
        return Err(CoreError::Validation {
            field: "ttl_secs".to_owned(),
            reason: "ttl_secs must be greater than zero".to_owned(),
        });
    }
    Ok(())
}

fn validate_watchlist_indicator(
    indicator: &str,
    protected_assets: &ProtectedAssets,
) -> Result<(), CoreError> {
    let lower = indicator.trim().trim_end_matches('.').to_ascii_lowercase();
    if lower.contains('*') || lower.contains('?') {
        return Err(CoreError::PolicyViolation {
            rule: "chatboard.unsafe_indicator_denied".to_owned(),
            reason: format!("wildcard watchlist indicator `{indicator}` is forbidden"),
        });
    }
    if lower == "localhost" || lower.ends_with(".localhost") {
        return Err(CoreError::PolicyViolation {
            rule: "chatboard.unsafe_indicator_denied".to_owned(),
            reason: format!("loopback host `{indicator}` cannot be placed on watchlist"),
        });
    }

    if let Some((addr_part, prefix_part)) = lower.split_once('/') {
        if prefix_part.parse::<u32>().ok() == Some(0) {
            return Err(CoreError::PolicyViolation {
                rule: "chatboard.unsafe_indicator_denied".to_owned(),
                reason: format!("any-route CIDR `{indicator}` is forbidden"),
            });
        }
        if let Some(ip) = parse_ip_candidate(addr_part)
            && is_unspecified_or_loopback(ip)
        {
            return Err(CoreError::PolicyViolation {
                rule: "chatboard.unsafe_indicator_denied".to_owned(),
                reason: format!("unspecified/loopback CIDR `{indicator}` is forbidden"),
            });
        }
        if protected_assets.is_protected(addr_part) {
            return Err(CoreError::PolicyViolation {
                rule: "chatboard.protected_asset_denied".to_owned(),
                reason: format!("watchlist indicator `{indicator}` targets a protected asset"),
            });
        }
    } else if let Some(ip) = parse_ip_candidate(&lower)
        && is_unspecified_or_loopback(ip)
    {
        return Err(CoreError::PolicyViolation {
            rule: "chatboard.unsafe_indicator_denied".to_owned(),
            reason: format!("unspecified/loopback address `{indicator}` is forbidden"),
        });
    }

    if protected_assets.is_protected(indicator) {
        return Err(CoreError::PolicyViolation {
            rule: "chatboard.protected_asset_denied".to_owned(),
            reason: format!("watchlist indicator `{indicator}` targets a protected asset"),
        });
    }
    Ok(())
}

fn parse_ip_candidate(raw: &str) -> Option<IpAddr> {
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Some(rest) = raw.strip_prefix('[')
        && let Some((host, after)) = rest.split_once(']')
        && (after.is_empty()
            || after
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok()))
        && let Ok(v6) = host.parse::<Ipv6Addr>()
    {
        return Some(IpAddr::V6(v6));
    }
    if let Some((host, port)) = raw.rsplit_once(':')
        && port.parse::<u16>().is_ok()
        && let Ok(v4) = host.parse::<Ipv4Addr>()
    {
        return Some(IpAddr::V4(v4));
    }
    None
}

fn is_unspecified_or_loopback(ip: IpAddr) -> bool {
    let normalized = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    };
    match normalized {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_loopback(),
    }
}

fn is_watchlist_suppression_op(op: &str) -> bool {
    matches!(
        op.to_ascii_lowercase().as_str(),
        "watchlist.suppress" | "watchlist.whitelist" | "watchlist_suppress" | "watchlist_whitelist"
    )
}
