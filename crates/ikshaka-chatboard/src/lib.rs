#![forbid(unsafe_code)]
//! Shared Stage 1–2 threat-intel RSS/Atom Chatboard hub, SQLite FTS5 indexing,
//! and asymmetric watchlist collaboration.

pub mod error;

pub use error::ChatboardError;
use std::sync::Arc;
use std::time::Duration;

use ikshaka_bus::PriorityEventBus;
use ikshaka_core::{BusMessage, BusPayload, BusPriority, ChatboardPost, CoreError, EventBus};
use ikshaka_policy::{EgressPolicyConfig, validate_egress_url};
use ikshaka_storage::sqlite::{DEFAULT_MAX_ACTIVE_TIGHTENING, DEFAULT_MAX_TIGHTENING_TTL_SECS};
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};

/// Default upper bound (2 MiB) on an individual fetched RSS/Atom feed body.
pub const DEFAULT_MAX_FEED_BYTES: usize = 2 * 1024 * 1024;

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

        for feed in &self.feeds {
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
            validate_egress_url(&feed.url, egress_policy).map_err(|err| match err {
                CoreError::PolicyViolation { rule, reason } => {
                    ChatboardError::PolicyViolation { rule, reason }
                }
                other => ChatboardError::Core(other),
            })?;
        }
        Ok(())
    }
}

/// Parses an RSS, Atom, or JSON Feed byte slice bounded by `max_bytes`.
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
    feed_rs::parser::parse(raw).map_err(|e| ChatboardError::FeedParse(e.to_string()))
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
        .use_preconfigured_tls(tls_cfg)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .map_err(|e| ChatboardError::Transport(format!("build RSS HTTP client: {e}")))
}

/// Publishes a [`ChatboardPost`] onto `PriorityEventBus` at `BusPriority::P1`.
pub async fn publish_post_to_bus(
    bus: &PriorityEventBus,
    post: ChatboardPost,
) -> Result<(), ChatboardError> {
    bus.publish(BusMessage::new(
        BusPriority::P1,
        BusPayload::ChatboardPost(post),
    ))
    .await
    .map_err(ChatboardError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chatboard_config_validates_bounds_and_rejects_ssrf_feed_urls() {
        let policy = EgressPolicyConfig::hybrid_operator(["www.cisa.gov"]);
        let valid = ChatboardConfig {
            feeds: vec![RssFeedConfig {
                label: "cisa-kev".to_owned(),
                url: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json".to_owned(),
                poll_interval_secs: 300,
                max_items_per_poll: 50,
            }],
            ..ChatboardConfig::default()
        };
        assert!(valid.validate(&policy).is_ok());

        let mut imds_feed = valid.clone();
        imds_feed.feeds[0].url = "https://169.254.169.254/latest/meta-data/".to_owned();
        assert!(matches!(
            imds_feed.validate(&policy),
            Err(ChatboardError::PolicyViolation { .. })
        ));

        let mut oversized_ttl = valid;
        oversized_ttl.max_tightening_ttl_secs = DEFAULT_MAX_TIGHTENING_TTL_SECS + 1;
        assert!(matches!(
            oversized_ttl.validate(&policy),
            Err(ChatboardError::Validation { .. })
        ));
    }

    #[test]
    fn chatboard_error_converts_to_core_error() {
        let core: CoreError =
            ChatboardError::ApprovalRequired("suppression requires human ticket".to_owned()).into();
        assert!(matches!(core, CoreError::ApprovalDenied { .. }));
    }

    #[test]
    fn rss_feed_parser_and_tls_client_work_with_bounds() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8" ?>
        <rss version="2.0"><channel><title>KEV</title><item>
        <title>CVE-2026-4242</title><description>Active exploit</description>
        </item></channel></rss>"#;
        let feed = parse_feed_bytes(xml, DEFAULT_MAX_FEED_BYTES).expect("parse valid RSS");
        assert_eq!(feed.entries.len(), 1);
        assert!(matches!(
            parse_feed_bytes(xml, 16),
            Err(ChatboardError::CapacityExceeded { .. })
        ));
        assert!(build_rss_http_client(10).is_ok());
    }

    #[tokio::test]
    async fn publish_post_to_bus_enqueues_chatboard_post() {
        use std::path::PathBuf;

        use chrono::Utc;
        use ikshaka_bus::BusConfig;
        use ikshaka_core::PostProvenance;
        use uuid::Uuid;

        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let dir = TempDirGuard(
            std::env::temp_dir().join(format!("ikshaka-chatboard-bus-{}", Uuid::now_v7())),
        );
        std::fs::create_dir_all(&dir.0).expect("create temp dir");

        let bus =
            PriorityEventBus::open(BusConfig::default(), dir.0.join("bus.redb")).expect("open bus");
        let post = ChatboardPost {
            post_id: Uuid::now_v7(),
            created_at: Utc::now(),
            provenance: PostProvenance::Rss,
            source_label: "cisa-kev".to_owned(),
            title: "CVE-2026-4242".to_owned(),
            body: "Sample advisory".to_owned(),
            iocs: vec!["198.51.100.88".to_owned()],
            referenced_events: Vec::new(),
        };
        publish_post_to_bus(&bus, post.clone())
            .await
            .expect("publish chatboard post");
        let msg = bus
            .recv()
            .await
            .expect("recv")
            .expect("bus message present");
        assert_eq!(msg.payload, BusPayload::ChatboardPost(post));
    }
}
