use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use ikshaka_core::{BusMessage, BusPayload, BusPriority, EventBus};

use crate::error::IngestError;

/// Per-source token bucket and inbound payload byte limits.
#[derive(Debug, Clone, PartialEq)]
pub struct RateLimitConfig {
    pub capacity: u64,
    pub refill_per_sec: f64,
    pub max_frame_bytes: usize,
    pub max_line_bytes: usize,
    pub max_tracked_sources: usize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            capacity: 5_000,
            refill_per_sec: 1_000.0,
            max_frame_bytes: 4 * 1024 * 1024,
            max_line_bytes: 256 * 1024,
            max_tracked_sources: 4_096,
        }
    }
}

impl RateLimitConfig {
    /// Validates non-zero capacities, positive finite refill rates, and bounded source tracking.
    pub fn validate(&self) -> Result<(), IngestError> {
        if self.capacity == 0 {
            return Err(IngestError::Validation {
                field: "capacity".to_owned(),
                reason: "must be greater than zero".to_owned(),
            });
        }
        if !self.refill_per_sec.is_finite() || self.refill_per_sec <= 0.0 {
            return Err(IngestError::Validation {
                field: "refill_per_sec".to_owned(),
                reason: "must be a positive finite float".to_owned(),
            });
        }
        if self.max_frame_bytes == 0 {
            return Err(IngestError::Validation {
                field: "max_frame_bytes".to_owned(),
                reason: "must be greater than zero".to_owned(),
            });
        }
        if self.max_line_bytes == 0 {
            return Err(IngestError::Validation {
                field: "max_line_bytes".to_owned(),
                reason: "must be greater than zero".to_owned(),
            });
        }
        if self.max_tracked_sources == 0 {
            return Err(IngestError::Validation {
                field: "max_tracked_sources".to_owned(),
                reason: "must be greater than zero".to_owned(),
            });
        }
        Ok(())
    }
}

/// Validates that an inbound frame does not exceed `max_frame_bytes`.
pub fn check_frame_bytes(len: usize, max_frame_bytes: usize) -> Result<(), IngestError> {
    if len > max_frame_bytes {
        return Err(IngestError::FrameTooLarge {
            len,
            max: max_frame_bytes,
        });
    }
    Ok(())
}

/// Validates that an inbound JSONL/syslog line does not exceed `max_line_bytes`.
pub fn check_line_bytes(len: usize, max_line_bytes: usize) -> Result<(), IngestError> {
    if len > max_line_bytes {
        return Err(IngestError::FrameTooLarge {
            len,
            max: max_line_bytes,
        });
    }
    Ok(())
}

/// Result of querying a [`SourceRateLimiter`].
#[derive(Debug, Clone, PartialEq)]
pub enum RateDecision {
    Allowed { remaining_tokens: f64 },
    Throttled { source: String, shed_count: u64 },
    P0BypassAllowed { remaining_tokens: f64 },
}

#[derive(Debug, Clone)]
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
    last_seen: Instant,
    shed_count: u64,
}

/// Per-source token bucket limiter with `ING-03` priority protection for `P0` alerts.
pub struct SourceRateLimiter {
    config: RateLimitConfig,
    buckets: Mutex<HashMap<String, TokenBucket>>,
    total_shed: AtomicU64,
}

impl SourceRateLimiter {
    /// Initializes a rate limiter after validating `config`.
    pub fn new(config: RateLimitConfig) -> Result<Self, IngestError> {
        config.validate()?;
        Ok(Self {
            config,
            buckets: Mutex::new(HashMap::new()),
            total_shed: AtomicU64::new(0),
        })
    }

    /// Returns the configured limits.
    pub fn config(&self) -> &RateLimitConfig {
        &self.config
    }

    /// Returns total shed events across all sources.
    pub fn total_shed(&self) -> u64 {
        self.total_shed.load(Ordering::Acquire)
    }

    /// Strictly acquires `cost` tokens at current wall clock without `P0` bypass.
    pub fn try_acquire_strict(&self, source: &str, cost: u64) -> RateDecision {
        self.try_acquire_strict_at(source, cost, Instant::now())
    }

    /// Deterministic clock variant of strict acquisition for reproducible unit tests.
    pub fn try_acquire_strict_at(&self, source: &str, cost: u64, now: Instant) -> RateDecision {
        self.acquire_inner(source, cost, false, now)
    }

    /// Priority-aware admission: throttles `P1`/`P2` on exhaustion while guaranteeing `P0` never drops.
    pub fn admit_with_priority(
        &self,
        source: &str,
        priority: BusPriority,
        cost: u64,
    ) -> RateDecision {
        self.admit_with_priority_at(source, priority, cost, Instant::now())
    }

    /// Deterministic clock variant of priority-aware admission (`ING-03`).
    pub fn admit_with_priority_at(
        &self,
        source: &str,
        priority: BusPriority,
        cost: u64,
        now: Instant,
    ) -> RateDecision {
        self.acquire_inner(source, cost, priority == BusPriority::P0, now)
    }

    fn acquire_inner(
        &self,
        source: &str,
        cost: u64,
        allow_p0_bypass: bool,
        now: Instant,
    ) -> RateDecision {
        let mut guard = match self.buckets.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };

        if !guard.contains_key(source)
            && guard.len() >= self.config.max_tracked_sources
            && let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, b)| b.last_seen)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
        }

        let bucket = guard
            .entry(source.to_owned())
            .or_insert_with(|| TokenBucket {
                tokens: self.config.capacity as f64,
                last_refill: now,
                last_seen: now,
                shed_count: 0,
            });

        let elapsed = now
            .saturating_duration_since(bucket.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            bucket.tokens = (bucket.tokens + elapsed * self.config.refill_per_sec)
                .min(self.config.capacity as f64);
            bucket.last_refill = now;
        }
        bucket.last_seen = now;

        let needed = cost as f64;
        if bucket.tokens >= needed {
            bucket.tokens -= needed;
            return RateDecision::Allowed {
                remaining_tokens: bucket.tokens,
            };
        }

        if allow_p0_bypass {
            return RateDecision::P0BypassAllowed {
                remaining_tokens: bucket.tokens,
            };
        }

        bucket.shed_count = bucket.shed_count.saturating_add(1);
        self.total_shed.fetch_add(1, Ordering::Release);
        RateDecision::Throttled {
            source: source.to_owned(),
            shed_count: bucket.shed_count,
        }
    }
}

/// Emits a `BusPayload::TelemetryShed` backpressure signal onto `EventBus` when `dropped_count > 0`.
pub async fn emit_telemetry_shed_if_needed(
    bus: &dyn EventBus,
    dropped_count: u64,
    reason: impl Into<String>,
) -> Result<(), IngestError> {
    if dropped_count == 0 {
        return Ok(());
    }
    let msg = BusMessage::new(
        BusPriority::P1,
        BusPayload::TelemetryShed {
            dropped_count,
            reason: reason.into(),
        },
    );
    bus.publish(msg).await?;
    Ok(())
}
