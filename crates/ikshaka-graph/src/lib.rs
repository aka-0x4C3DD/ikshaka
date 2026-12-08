#![forbid(unsafe_code)]
//! Sliding-window `petgraph` entity graph clustering and anomaly scoring for Stage 1 triage.

mod config;
mod graph;
mod scoring;

pub use config::GraphWindowConfig;
pub use graph::SlidingEntityGraph;
pub use scoring::{AnomalyVector, GraphAnomalyReport};
