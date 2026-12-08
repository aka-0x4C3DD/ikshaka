#![forbid(unsafe_code)]
//! Stage 1 fast triage engine, deterministic pre-filter, window condenser, Stage 2 co-scorer,
//! and pure-Rust BYO `POST /v1/systemone` client.

pub mod client;
pub mod condenser;
pub mod coscore;
pub mod engine;
pub mod error;
pub mod prefilter;
pub mod profile;

pub use client::{System1Client, System1Evaluation};
pub use condenser::{CondensedWindow, WindowCondenser, estimate_tokens};
pub use coscore::{
    CoScoreBatchRequest, CoScoreBatchResponse, CoScoreCard, CoScoreItem, CoScorer,
    MAX_COSCORE_BATCH_SIZE,
};
pub use engine::{CircuitBreakerConfig, Stage1TriageEngine};
pub use error::TriageError;
pub use prefilter::{PreFilter, PreFilterConfig, PreFilterDecision};
pub use profile::{
    CLOUD_JEV_MAX_TOKENS_CAP, CUSTOM_MAX_TOKENS_CAP, DeploymentTopology, KEV_27B_MAX_TOKENS_CAP,
    KEV_MAX_CHOICE_OPTIONS_CAP, KEV_SMALL_MAX_TOKENS_CAP, SEMIF_MAX_CHOICE_OPTIONS_CAP,
    SEMIF_MAX_TOKENS_CAP, System1EndpointKind, System1EndpointProfile, System1Primitive,
    System1TransportConfig,
};
