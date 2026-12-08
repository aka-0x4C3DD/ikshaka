#![forbid(unsafe_code)]
//! Shared Stage 1–2 threat-intel RSS/Atom Chatboard hub, SQLite FTS5 indexing,
//! and asymmetric watchlist collaboration.

pub mod error;
pub mod hub;
pub mod ioc;
pub mod rss;

pub use error::ChatboardError;
pub use hub::{
    DEFAULT_WATCHLIST_RATE_MAX_CALLS, DEFAULT_WATCHLIST_RATE_WINDOW_SECS, MAX_POST_BODY_BYTES,
    MAX_POST_IOCS, MAX_POST_TITLE_BYTES, MAX_SEARCH_LIMIT, MAX_SEARCH_QUERY_BYTES,
    MAX_WATCHLIST_INDICATOR_BYTES, MAX_WATCHLIST_REASON_BYTES, SqliteChatboardHub,
};
pub use ioc::{MAX_EXTRACTED_IOCS, extract_iocs};
pub use rss::{
    ChatboardConfig, DEFAULT_MAX_FEED_BYTES, DEFAULT_RSS_TIMEOUT_SECS, DnsLookupFn,
    MAX_RSS_TIGHTENING_TTL_SECS, PollReport, RssFeedConfig, RssFeedPoller, build_rss_http_client,
    parse_feed_bytes,
};

use ikshaka_bus::PriorityEventBus;
use ikshaka_core::{BusMessage, BusPayload, BusPriority, ChatboardPost, EventBus};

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
    use ikshaka_core::CoreError;
    use ikshaka_policy::EgressPolicyConfig;
    use ikshaka_storage::sqlite::DEFAULT_MAX_TIGHTENING_TTL_SECS;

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
