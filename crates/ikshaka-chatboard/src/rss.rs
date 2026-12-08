use std::collections::{HashSet, VecDeque};
use std::error::Error as StdError;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use ikshaka_core::{
    ChatboardHub, ChatboardPost, CoreError, EntityKind, IocWatchlistProposal, PostProvenance,
    WatchlistAction, sha256_hex,
};
use ikshaka_policy::{
    EgressPolicyConfig, MAX_REDIRECT_HOPS, frame_untrusted_rss, resolve_and_pin_socket_addr,
    strip_ansi_and_control, validate_connect_addrs, validate_egress_url, validate_redirect_hop,
};
use ikshaka_storage::CursorDedupStore;
use ikshaka_storage::sqlite::{DEFAULT_MAX_ACTIVE_TIGHTENING, DEFAULT_MAX_TIGHTENING_TTL_SECS};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::LOCATION;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};
use url::{Host, Url};
use uuid::Uuid;

use crate::ChatboardError;
use crate::hub::{MAX_POST_BODY_BYTES, MAX_POST_IOCS, MAX_POST_TITLE_BYTES, SqliteChatboardHub};
use crate::ioc::extract_iocs;

/// Default upper bound (2 MiB) on an individual fetched RSS/Atom feed body.
pub const DEFAULT_MAX_FEED_BYTES: usize = 2 * 1024 * 1024;

/// Default HTTP request timeout (seconds) for RSS/Atom/JSON Feed polling.
pub const DEFAULT_RSS_TIMEOUT_SECS: u64 = 15;

/// Hard upper bound (1 hour) on automated RSS-originated watchlist tightening TTLs.
pub const MAX_RSS_TIGHTENING_TTL_SECS: u64 = 3_600;

const IN_MEMORY_DEDUP_CAP: usize = 10_000;

/// Custom DNS lookup hook for deterministic connect-time DNS-rebinding verification.
pub type DnsLookupFn = Arc<dyn Fn(&str) -> Result<Vec<SocketAddr>, ChatboardError> + Send + Sync>;

/// Configuration for a single RSS/Atom/JSON Feed source ingested by the Chatboard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RssFeedConfig {
    pub label: String,
    pub url: String,
    pub poll_interval_secs: u64,
    pub max_items_per_poll: usize,
}

/// Runtime bounds and egress configuration for `ikshaka-chatboard`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatboardConfig {
    pub feeds: Vec<RssFeedConfig>,
    pub max_feed_bytes: usize,
    pub max_tightening_ttl_secs: u64,
    pub max_active_tightening: usize,
}

impl Default for ChatboardConfig {
    fn default() -> Self {
        Self {
            feeds: Vec::new(),
            max_feed_bytes: DEFAULT_MAX_FEED_BYTES,
            max_tightening_ttl_secs: DEFAULT_MAX_TIGHTENING_TTL_SECS,
            max_active_tightening: DEFAULT_MAX_ACTIVE_TIGHTENING,
        }
    }
}

impl ChatboardConfig {
    /// Validates feed schedules, byte/TTL caps, and SSRF/topology egress rules for every feed URL.
    pub fn validate(&self, egress_policy: &EgressPolicyConfig) -> Result<(), ChatboardError> {
        self.validate_bounds()?;
        for feed in &self.feeds {
            validate_feed_metadata(feed)?;
            validate_egress_url(&feed.url, egress_policy).map_err(map_core_err)?;
        }
        Ok(())
    }

    fn validate_bounds(&self) -> Result<(), ChatboardError> {
        if self.max_feed_bytes == 0 {
            return Err(ChatboardError::Validation {
                field: "max_feed_bytes".to_owned(),
                reason: "must be greater than zero".to_owned(),
            });
        }
        if self.max_tightening_ttl_secs == 0
            || self.max_tightening_ttl_secs > DEFAULT_MAX_TIGHTENING_TTL_SECS
        {
            return Err(ChatboardError::Validation {
                field: "max_tightening_ttl_secs".to_owned(),
                reason: format!("must be within 1..={DEFAULT_MAX_TIGHTENING_TTL_SECS}"),
            });
        }
        if self.max_active_tightening == 0
            || self.max_active_tightening > DEFAULT_MAX_ACTIVE_TIGHTENING
        {
            return Err(ChatboardError::Validation {
                field: "max_active_tightening".to_owned(),
                reason: format!("must be within 1..={DEFAULT_MAX_ACTIVE_TIGHTENING}"),
            });
        }
        Ok(())
    }
}

/// Summary emitted after polling one RSS/Atom/JSON Feed source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollReport {
    pub feed_label: String,
    pub fetched_bytes: usize,
    pub new_posts: usize,
    pub deduplicated_items: usize,
    pub tightening_iocs_added: usize,
}

#[derive(Clone)]
struct FeedDnsResolver {
    allow_local_loopback_mirrors: bool,
    custom_lookup: Option<DnsLookupFn>,
}

impl FeedDnsResolver {
    async fn resolve_and_pin(&self, host: &str) -> Result<SocketAddr, ChatboardError> {
        let addrs: Vec<SocketAddr> = if let Some(lookup) = &self.custom_lookup {
            lookup(host)?
        } else {
            tokio::net::lookup_host((host, 0))
                .await
                .map_err(|e| ChatboardError::Transport(format!("DNS lookup `{host}`: {e}")))?
                .collect()
        };

        if host.eq_ignore_ascii_case("localhost") {
            if !self.allow_local_loopback_mirrors {
                return Err(ChatboardError::PolicyViolation {
                    rule: "ssrf.blocked_host".to_owned(),
                    reason:
                        "loopback host `localhost` is blocked without allow_local_loopback_mirrors"
                            .to_owned(),
                });
            }
            if addrs.is_empty() {
                return Err(ChatboardError::PolicyViolation {
                    rule: "ssrf.no_resolved_addrs".to_owned(),
                    reason: "DNS resolution returned no socket addresses".to_owned(),
                });
            }
            for addr in &addrs {
                if !is_strict_loopback_ip(addr.ip()) {
                    return Err(ChatboardError::PolicyViolation {
                        rule: "ssrf.loopback_dns_rebinding".to_owned(),
                        reason: format!(
                            "loopback host `{host}` resolved to non-loopback address `{}`",
                            addr.ip()
                        ),
                    });
                }
            }
            return Ok(addrs
                .iter()
                .copied()
                .find(SocketAddr::is_ipv4)
                .unwrap_or(addrs[0]));
        }

        validate_connect_addrs(&addrs).map_err(map_core_err)?;
        let synthetic = Url::parse(&format!("https://{host}/")).map_err(|e| {
            ChatboardError::PolicyViolation {
                rule: "ssrf.invalid_url".to_owned(),
                reason: format!("invalid resolved host `{host}`: {e}"),
            }
        })?;
        resolve_and_pin_socket_addr(&synthetic, &addrs).map_err(map_core_err)
    }
}

impl Resolve for FeedDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let resolver = self.clone();
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let pinned = resolver.resolve_and_pin(&host).await?;
            let iter: Addrs = Box::new(std::iter::once(pinned));
            Ok(iter)
        })
    }
}

#[derive(Default)]
struct BoundedSeenSet {
    set: HashSet<String>,
    order: VecDeque<String>,
}

impl BoundedSeenSet {
    fn record_if_new(&mut self, key: String) -> bool {
        if self.set.contains(&key) {
            return false;
        }
        if self.order.len() >= IN_MEMORY_DEDUP_CAP
            && let Some(oldest) = self.order.pop_front()
        {
            self.set.remove(&oldest);
        }
        self.set.insert(key.clone());
        self.order.push_back(key);
        true
    }
}

/// SSRF-hardened, streaming-bounded RSS/Atom/JSON Feed poller ingesting untrusted threat-intel
/// items into [`SqliteChatboardHub`] with XML delimiter escaping and bounded IoC tightening.
pub struct RssFeedPoller {
    config: ChatboardConfig,
    egress_policy: EgressPolicyConfig,
    allow_local_loopback_mirrors: bool,
    timeout_secs: u64,
    roots: RootCertStore,
    dns_lookup: Option<DnsLookupFn>,
    dedup_store: Option<Arc<CursorDedupStore>>,
    seen_in_memory: Mutex<BoundedSeenSet>,
    auto_tighten_iocs: bool,
}

impl fmt::Debug for RssFeedPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RssFeedPoller")
            .field("feed_count", &self.config.feeds.len())
            .field("max_feed_bytes", &self.config.max_feed_bytes)
            .field(
                "allow_local_loopback_mirrors",
                &self.allow_local_loopback_mirrors,
            )
            .field("timeout_secs", &self.timeout_secs)
            .field("has_custom_dns_lookup", &self.dns_lookup.is_some())
            .field("has_dedup_store", &self.dedup_store.is_some())
            .field("auto_tighten_iocs", &self.auto_tighten_iocs)
            .finish()
    }
}

impl RssFeedPoller {
    /// Creates an [`RssFeedPoller`] enforcing `config` bounds and `egress_policy`.
    pub fn new(
        config: ChatboardConfig,
        egress_policy: EgressPolicyConfig,
    ) -> Result<Self, ChatboardError> {
        config.validate_bounds()?;
        for feed in &config.feeds {
            validate_feed_metadata(feed)?;
        }
        Ok(Self {
            config,
            egress_policy,
            allow_local_loopback_mirrors: false,
            timeout_secs: DEFAULT_RSS_TIMEOUT_SECS,
            roots: RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
            dns_lookup: None,
            dedup_store: None,
            seen_in_memory: Mutex::new(BoundedSeenSet::default()),
            auto_tighten_iocs: true,
        })
    }

    /// Explicitly permits local loopback mirrors (`127.0.0.1`, `localhost`, `::1`) for
    /// air-gapped local mirrors or Tier 1 test servers while keeping non-loopback SSRF rules strict.
    pub fn with_allow_local_loopback_mirrors(mut self, allow: bool) -> Self {
        self.allow_local_loopback_mirrors = allow;
        self
    }

    /// Configures per-request HTTP timeout (seconds).
    pub fn with_timeout_secs(mut self, timeout_secs: u64) -> Result<Self, ChatboardError> {
        if timeout_secs == 0 {
            return Err(ChatboardError::Validation {
                field: "timeout_secs".to_owned(),
                reason: "timeout_secs must be greater than zero".to_owned(),
            });
        }
        self.timeout_secs = timeout_secs;
        Ok(self)
    }

    /// Configures an explicit PEM CA bundle (e.g., internal SOC CA or loopback test CA).
    pub fn with_custom_ca_pem(mut self, ca_pem: impl Into<String>) -> Result<Self, ChatboardError> {
        let pem = ca_pem.into();
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| ChatboardError::Transport(format!("invalid custom CA PEM: {e}")))?;
        if certs.is_empty() {
            return Err(ChatboardError::Validation {
                field: "custom_ca_pem".to_owned(),
                reason: "must contain at least one X.509 certificate".to_owned(),
            });
        }
        let mut store = RootCertStore::empty();
        let (added, ignored) = store.add_parsable_certificates(certs);
        if added == 0 {
            return Err(ChatboardError::Transport(format!(
                "failed to load custom CA certificate into RootCertStore (ignored={ignored})"
            )));
        }
        self.roots = store;
        Ok(self)
    }

    /// Attaches a connect-time DNS lookup hook routed through [`FeedDnsResolver`].
    pub fn with_dns_lookup(mut self, lookup: DnsLookupFn) -> Self {
        self.dns_lookup = Some(lookup);
        self
    }

    /// Attaches a durable `redb` [`CursorDedupStore`] under namespace `"chatboard_rss"`.
    pub fn with_dedup_store(mut self, store: Arc<CursorDedupStore>) -> Self {
        self.dedup_store = Some(store);
        self
    }

    /// Controls whether extracted IoCs automatically submit bounded `AddTightening` proposals.
    pub fn with_auto_tighten_iocs(mut self, enabled: bool) -> Self {
        self.auto_tighten_iocs = enabled;
        self
    }

    /// Returns a reference to the poller configuration.
    pub fn config(&self) -> &ChatboardConfig {
        &self.config
    }

    /// Returns a reference to the egress policy.
    pub fn egress_policy(&self) -> &EgressPolicyConfig {
        &self.egress_policy
    }

    /// Polls every configured feed in [`ChatboardConfig::feeds`] sequentially.
    pub async fn poll_all(
        &self,
        hub: &SqliteChatboardHub,
    ) -> Result<Vec<PollReport>, ChatboardError> {
        let client = self.build_http_client()?;
        let mut reports = Vec::with_capacity(self.config.feeds.len());
        for feed in &self.config.feeds {
            reports.push(self.poll_feed_with_client(&client, feed, hub).await?);
        }
        Ok(reports)
    }

    /// Polls a single `feed`, deduplicating entries, framing untrusted XML content, indexing
    /// posts onto `hub`, and submitting bounded TTL tightening proposals for extracted IoCs.
    pub async fn poll_feed(
        &self,
        feed: &RssFeedConfig,
        hub: &SqliteChatboardHub,
    ) -> Result<PollReport, ChatboardError> {
        let client = self.build_http_client()?;
        self.poll_feed_with_client(&client, feed, hub).await
    }

    async fn poll_feed_with_client(
        &self,
        client: &reqwest::Client,
        feed: &RssFeedConfig,
        hub: &SqliteChatboardHub,
    ) -> Result<PollReport, ChatboardError> {
        validate_feed_metadata(feed)?;
        let (initial_url, initial_is_loopback) = self.validate_initial_url(&feed.url)?;
        let raw_bytes = self
            .fetch_with_manual_redirects(client, initial_url, initial_is_loopback, &feed.label)
            .await?;
        let fetched_bytes = raw_bytes.len();
        let parsed_feed = parse_feed_bytes(&raw_bytes, self.config.max_feed_bytes)?;

        let clean_label = strip_ansi_and_control(&feed.label).trim().to_owned();
        let ttl_secs = self
            .config
            .max_tightening_ttl_secs
            .min(MAX_RSS_TIGHTENING_TTL_SECS);
        let mut new_posts = 0usize;
        let mut deduplicated_items = 0usize;
        let mut tightening_iocs_added = 0usize;
        let mut tightening_halted = false;

        for entry in parsed_feed.entries.iter().take(feed.max_items_per_poll) {
            let entry_id = compute_entry_dedup_id(&clean_label, entry);
            if !self.mark_entry_if_new(&clean_label, &entry_id)? {
                deduplicated_items += 1;
                continue;
            }

            let post_id = Uuid::now_v7();
            let raw_title = entry
                .title
                .as_ref()
                .map(|t| t.content.as_str())
                .unwrap_or("(untitled)");
            let clean_title = sanitize_bounded_title(raw_title);
            let clean_summary = combine_entry_text(entry);

            let combined_for_ioc = if clean_summary.is_empty() {
                clean_title.clone()
            } else {
                format!("{clean_title}\n{clean_summary}")
            };
            let mut iocs = extract_iocs(&combined_for_ioc);
            iocs.truncate(MAX_POST_IOCS);

            let framed_body =
                frame_bounded_rss(&clean_label, &post_id.to_string(), &combined_for_ioc);

            let post = ChatboardPost {
                post_id,
                created_at: Utc::now(),
                provenance: PostProvenance::Rss,
                source_label: clean_label.clone(),
                title: clean_title,
                body: framed_body,
                iocs: iocs.clone(),
                referenced_events: Vec::new(),
            };
            hub.append_pre_framed_rss_post(post).await?;
            new_posts += 1;

            if self.auto_tighten_iocs && !tightening_halted {
                for ioc in iocs {
                    let proposal = IocWatchlistProposal {
                        proposal_id: Uuid::now_v7(),
                        proposed_by: PostProvenance::Rss,
                        action: WatchlistAction::AddTightening,
                        indicator_kind: infer_ioc_entity_kind(&ioc),
                        indicator_value: ioc,
                        ttl_secs,
                        reason: format!(
                            "RSS feed `{clean_label}` advisory IoC from post {post_id}"
                        ),
                        approval_ticket_id: None,
                    };
                    match hub.propose_ioc_watchlist(proposal, None).await {
                        Ok(()) => tightening_iocs_added += 1,
                        Err(CoreError::PolicyViolation { rule, .. })
                            if rule == "chatboard.watchlist_rate_limit" =>
                        {
                            tightening_halted = true;
                            break;
                        }
                        Err(CoreError::CapacityExceeded { .. } | CoreError::KillSwitchActive) => {
                            tightening_halted = true;
                            break;
                        }
                        Err(CoreError::PolicyViolation { .. } | CoreError::Validation { .. }) => {
                            // Protected asset or invalid IoC inside untrusted feed is skipped cleanly.
                        }
                        Err(other) => return Err(ChatboardError::Core(other)),
                    }
                }
            }
        }

        Ok(PollReport {
            feed_label: clean_label,
            fetched_bytes,
            new_posts,
            deduplicated_items,
            tightening_iocs_added,
        })
    }

    fn build_http_client(&self) -> Result<reqwest::Client, ChatboardError> {
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let _ = provider.clone().install_default();
        let tls_cfg = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| ChatboardError::Transport(format!("rustls protocol versions: {e}")))?
            .with_root_certificates(self.roots.clone())
            .with_no_client_auth();

        let resolver = FeedDnsResolver {
            allow_local_loopback_mirrors: self.allow_local_loopback_mirrors,
            custom_lookup: self.dns_lookup.clone(),
        };

        reqwest::Client::builder()
            .tls_backend_preconfigured(tls_cfg)
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(resolver))
            .timeout(Duration::from_secs(self.timeout_secs))
            .build()
            .map_err(|e| ChatboardError::Transport(format!("build RSS HTTP client: {e}")))
    }

    fn validate_initial_url(&self, raw_url: &str) -> Result<(Url, bool), ChatboardError> {
        let parsed = Url::parse(raw_url).map_err(|err| ChatboardError::PolicyViolation {
            rule: "ssrf.invalid_url".to_owned(),
            reason: format!("invalid URL: {err}"),
        })?;
        if self.allow_local_loopback_mirrors && is_explicit_loopback_url(&parsed) {
            return Ok((parsed, true));
        }
        let validated = validate_egress_url(raw_url, &self.egress_policy).map_err(map_core_err)?;
        Ok((validated, false))
    }

    fn validate_redirect_target(
        &self,
        current_url: &Url,
        location: &str,
        hop_count: usize,
        initial_is_loopback: bool,
    ) -> Result<Url, ChatboardError> {
        if hop_count > MAX_REDIRECT_HOPS {
            return Err(ChatboardError::CapacityExceeded {
                resource: "http_redirect_hops".to_owned(),
                limit: MAX_REDIRECT_HOPS,
            });
        }
        let next = current_url
            .join(location)
            .map_err(|err| ChatboardError::PolicyViolation {
                rule: "ssrf.invalid_redirect".to_owned(),
                reason: format!("invalid redirect target `{location}`: {err}"),
            })?;
        if initial_is_loopback
            && self.allow_local_loopback_mirrors
            && is_explicit_loopback_url(&next)
        {
            return Ok(next);
        }
        validate_redirect_hop(current_url, location, hop_count, &self.egress_policy)
            .map_err(map_core_err)
    }

    async fn fetch_with_manual_redirects(
        &self,
        client: &reqwest::Client,
        mut current_url: Url,
        initial_is_loopback: bool,
        feed_label: &str,
    ) -> Result<Vec<u8>, ChatboardError> {
        let mut hop_count = 0usize;
        loop {
            let mut resp = client
                .get(current_url.clone())
                .send()
                .await
                .map_err(extract_reqwest_error)?;

            if resp.status().is_redirection() {
                hop_count += 1;
                let location = resp
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        ChatboardError::Transport(format!(
                            "feed `{feed_label}` redirect {} missing Location header",
                            resp.status()
                        ))
                    })?;
                current_url = self.validate_redirect_target(
                    &current_url,
                    location,
                    hop_count,
                    initial_is_loopback,
                )?;
                continue;
            }

            if !resp.status().is_success() {
                return Err(ChatboardError::Transport(format!(
                    "feed `{feed_label}` returned HTTP status {}",
                    resp.status()
                )));
            }

            if let Some(len) = resp.content_length()
                && len > self.config.max_feed_bytes as u64
            {
                return Err(ChatboardError::CapacityExceeded {
                    resource: "rss_feed_bytes".to_owned(),
                    limit: self.config.max_feed_bytes,
                });
            }

            let mut buf = Vec::with_capacity(
                usize::try_from(resp.content_length().unwrap_or(0))
                    .unwrap_or(0)
                    .min(self.config.max_feed_bytes),
            );
            while let Some(chunk) = resp.chunk().await.map_err(extract_reqwest_error)? {
                if buf.len().saturating_add(chunk.len()) > self.config.max_feed_bytes {
                    return Err(ChatboardError::CapacityExceeded {
                        resource: "rss_feed_bytes".to_owned(),
                        limit: self.config.max_feed_bytes,
                    });
                }
                buf.extend_from_slice(&chunk);
            }
            return Ok(buf);
        }
    }

    fn mark_entry_if_new(&self, feed_label: &str, entry_id: &str) -> Result<bool, ChatboardError> {
        let key = format!(
            "chatboard_rss:{}:{}",
            feed_label,
            sha256_hex(entry_id.as_bytes())
        );
        if let Some(store) = &self.dedup_store {
            return store.record_if_new(&key).map_err(ChatboardError::from);
        }
        let mut guard = match self.seen_in_memory.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        Ok(guard.record_if_new(key))
    }
}

/// Parses an RSS, Atom, or JSON Feed byte slice bounded by `max_bytes` with deterministic
/// fallback entry IDs when items omit `<guid>`/`<link>`.
pub fn parse_feed_bytes(
    raw: &[u8],
    max_bytes: usize,
) -> Result<feed_rs::model::Feed, ChatboardError> {
    if max_bytes == 0 || raw.len() > max_bytes {
        return Err(ChatboardError::CapacityExceeded {
            resource: "rss_feed_bytes".to_owned(),
            limit: max_bytes,
        });
    }
    let parser = feed_rs::parser::Builder::new()
        .id_generator(|links, title, uri| {
            let mut seed = String::new();
            for link in links {
                seed.push_str(&link.href);
                seed.push('\0');
            }
            if let Some(t) = title {
                seed.push_str(&t.content);
                seed.push('\0');
            }
            if let Some(u) = uri {
                seed.push_str(u);
            }
            format!("sha256:{}", sha256_hex(seed.as_bytes()))
        })
        .build();
    parser
        .parse(raw)
        .map_err(|e| ChatboardError::FeedParse(e.to_string()))
}

/// Builds a `rustls` (`ring` + `webpki-roots`) HTTP client with automatic redirects disabled
/// so every redirect hop is explicitly validated against SSRF policy.
pub fn build_rss_http_client(timeout_secs: u64) -> Result<reqwest::Client, ChatboardError> {
    if timeout_secs == 0 {
        return Err(ChatboardError::Validation {
            field: "timeout_secs".to_owned(),
            reason: "timeout_secs must be greater than zero".to_owned(),
        });
    }
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let _ = provider.clone().install_default();
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| ChatboardError::Transport(format!("rustls protocol versions: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();

    reqwest::Client::builder()
        .tls_backend_preconfigured(tls_cfg)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .map_err(|e| ChatboardError::Transport(format!("build RSS HTTP client: {e}")))
}

fn validate_feed_metadata(feed: &RssFeedConfig) -> Result<(), ChatboardError> {
    if feed.label.trim().is_empty() || feed.label.chars().any(char::is_control) {
        return Err(ChatboardError::Validation {
            field: "feeds.label".to_owned(),
            reason: "feed label must be non-empty and free of control chars".to_owned(),
        });
    }
    if feed.poll_interval_secs == 0 {
        return Err(ChatboardError::Validation {
            field: "feeds.poll_interval_secs".to_owned(),
            reason: "poll_interval_secs must be greater than zero".to_owned(),
        });
    }
    if feed.max_items_per_poll == 0 {
        return Err(ChatboardError::Validation {
            field: "feeds.max_items_per_poll".to_owned(),
            reason: "max_items_per_poll must be greater than zero".to_owned(),
        });
    }
    Ok(())
}

fn is_explicit_loopback_url(url: &Url) -> bool {
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    match url.host() {
        Some(Host::Ipv4(v4)) => v4.is_loopback(),
        Some(Host::Ipv6(v6)) => v6.is_loopback(),
        Some(Host::Domain(dom)) => dom.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

fn is_strict_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

fn map_core_err(err: CoreError) -> ChatboardError {
    match err {
        CoreError::PolicyViolation { rule, reason } => {
            ChatboardError::PolicyViolation { rule, reason }
        }
        CoreError::CapacityExceeded { resource, limit } => {
            ChatboardError::CapacityExceeded { resource, limit }
        }
        CoreError::Validation { field, reason } => ChatboardError::Validation { field, reason },
        other => ChatboardError::Core(other),
    }
}

fn extract_reqwest_error(err: reqwest::Error) -> ChatboardError {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(&err);
    while let Some(source) = cur {
        if let Some(chat_err) = source.downcast_ref::<ChatboardError>() {
            return clone_chatboard_error(chat_err);
        }
        cur = source.source();
    }
    ChatboardError::Transport(format!("RSS HTTP fetch failed: {err}"))
}

fn clone_chatboard_error(err: &ChatboardError) -> ChatboardError {
    match err {
        ChatboardError::Validation { field, reason } => ChatboardError::Validation {
            field: field.clone(),
            reason: reason.clone(),
        },
        ChatboardError::PolicyViolation { rule, reason } => ChatboardError::PolicyViolation {
            rule: rule.clone(),
            reason: reason.clone(),
        },
        ChatboardError::FeedParse(msg) => ChatboardError::FeedParse(msg.clone()),
        ChatboardError::Transport(msg) => ChatboardError::Transport(msg.clone()),
        ChatboardError::ApprovalRequired(msg) => ChatboardError::ApprovalRequired(msg.clone()),
        ChatboardError::CapacityExceeded { resource, limit } => ChatboardError::CapacityExceeded {
            resource: resource.clone(),
            limit: *limit,
        },
        ChatboardError::Core(core_err) => ChatboardError::Core(core_err.clone()),
        ChatboardError::Io(io_err) => ChatboardError::Transport(io_err.to_string()),
    }
}

fn sanitize_bounded_title(raw: &str) -> String {
    let cleaned = strip_ansi_and_control(raw).trim().to_owned();
    if cleaned.is_empty() {
        return "(untitled)".to_owned();
    }
    truncate_utf8(&cleaned, MAX_POST_TITLE_BYTES).to_owned()
}

fn combine_entry_text(entry: &feed_rs::model::Entry) -> String {
    let summary = entry
        .summary
        .as_ref()
        .map(|t| strip_ansi_and_control(&t.content))
        .unwrap_or_default();
    let content = entry
        .content
        .as_ref()
        .and_then(|c| c.body.as_deref())
        .map(strip_ansi_and_control)
        .unwrap_or_default();

    let summary_trimmed = summary.trim();
    let content_trimmed = content.trim();
    match (summary_trimmed.is_empty(), content_trimmed.is_empty()) {
        (true, true) => String::new(),
        (false, true) => summary_trimmed.to_owned(),
        (true, false) => content_trimmed.to_owned(),
        (false, false) if summary_trimmed == content_trimmed => summary_trimmed.to_owned(),
        (false, false) => format!("{summary_trimmed}\n{content_trimmed}"),
    }
}

fn compute_entry_dedup_id(feed_label: &str, entry: &feed_rs::model::Entry) -> String {
    if !entry.id.trim().is_empty() {
        return entry.id.trim().to_owned();
    }
    let title = entry
        .title
        .as_ref()
        .map(|t| t.content.as_str())
        .unwrap_or("");
    let summary = entry
        .summary
        .as_ref()
        .map(|t| t.content.as_str())
        .unwrap_or("");
    format!(
        "fallback:{}",
        sha256_hex(format!("{feed_label}\0{title}\0{summary}").as_bytes())
    )
}

fn frame_bounded_rss(feed_label: &str, post_id: &str, raw_content: &str) -> String {
    let mut cap = raw_content.len().min(MAX_POST_BODY_BYTES);
    loop {
        let slice = truncate_utf8(raw_content, cap);
        let framed = frame_untrusted_rss(feed_label, post_id, slice);
        if framed.len() <= MAX_POST_BODY_BYTES || cap == 0 {
            return framed;
        }
        cap = cap.saturating_sub(256).min(slice.len().saturating_sub(1));
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn infer_ioc_entity_kind(ioc: &str) -> EntityKind {
    if ioc.parse::<IpAddr>().is_ok() {
        EntityKind::Ip
    } else if ioc.len() == 64 && ikshaka_policy::is_strict_file_hash(ioc) {
        EntityKind::FileHash
    } else if ioc.starts_with("CVE-") {
        EntityKind::Rule
    } else {
        EntityKind::Domain
    }
}
