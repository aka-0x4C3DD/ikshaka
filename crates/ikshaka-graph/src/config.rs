use ikshaka_core::CoreError;
use serde::{Deserialize, Serialize};

/// Configuration controlling sliding-window bounds and structural anomaly thresholds
/// for [`crate::SlidingEntityGraph`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphWindowConfig {
    /// Sliding retention horizon in seconds relative to newest `ingest_ts`.
    pub window_secs: u64,
    /// Maximum active vertices retained in the in-memory graph.
    pub max_nodes: usize,
    /// Maximum active directed edges retained in the in-memory graph.
    pub max_edges: usize,
    /// Out-degree threshold above which a vertex exhibits a fan-out spike.
    pub fanout_spike_degree_threshold: usize,
    /// Minimum host/IP/user hop depth treated as lateral movement.
    pub lateral_hop_threshold: usize,
    /// Minimum timestamped observations on an edge before evaluating periodic C2 beaconing.
    pub beaconing_min_samples: usize,
    /// Maximum inter-arrival coefficient of variation (`std_dev / mean`) classified as beaconing.
    pub beaconing_max_jitter_cv: f64,
}

impl Default for GraphWindowConfig {
    fn default() -> Self {
        Self {
            window_secs: 900,
            max_nodes: 4_096,
            max_edges: 16_384,
            fanout_spike_degree_threshold: 8,
            lateral_hop_threshold: 2,
            beaconing_min_samples: 4,
            beaconing_max_jitter_cv: 0.25,
        }
    }
}

const MAX_WINDOW_SECS: u64 = 3_153_600_000; // 100 years; keeps chrono::TimeDelta arithmetic overflow-free

impl GraphWindowConfig {
    /// Validates window bounds and anomaly thresholds, failing closed on invalid parameters.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.window_secs == 0 || self.window_secs > MAX_WINDOW_SECS {
            return Err(CoreError::Validation {
                field: "window_secs".to_owned(),
                reason: format!("must be within 1..={MAX_WINDOW_SECS}"),
            });
        }
        if self.max_nodes == 0 {
            return Err(CoreError::Validation {
                field: "max_nodes".to_owned(),
                reason: "must be greater than zero".to_owned(),
            });
        }
        if self.max_edges == 0 {
            return Err(CoreError::Validation {
                field: "max_edges".to_owned(),
                reason: "must be greater than zero".to_owned(),
            });
        }
        if self.fanout_spike_degree_threshold < 2 {
            return Err(CoreError::Validation {
                field: "fanout_spike_degree_threshold".to_owned(),
                reason: "must be at least 2".to_owned(),
            });
        }
        if self.lateral_hop_threshold == 0 {
            return Err(CoreError::Validation {
                field: "lateral_hop_threshold".to_owned(),
                reason: "must be at least 1".to_owned(),
            });
        }
        if self.beaconing_min_samples < 3 {
            return Err(CoreError::Validation {
                field: "beaconing_min_samples".to_owned(),
                reason: "must be at least 3 samples (2 inter-arrival intervals)".to_owned(),
            });
        }
        if !self.beaconing_max_jitter_cv.is_finite()
            || !(0.0..=1.0).contains(&self.beaconing_max_jitter_cv)
        {
            return Err(CoreError::Validation {
                field: "beaconing_max_jitter_cv".to_owned(),
                reason: "must be a finite float in 0.0..=1.0".to_owned(),
            });
        }
        Ok(())
    }
}
