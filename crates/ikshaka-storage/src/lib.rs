#![forbid(unsafe_code)]
//! Lean operational, cursor, artifact vault, OS keyring, and BYO sink storage for Ikshaka.

mod fs_util;
pub mod keyring_store;
#[cfg(any(feature = "analytics-duckdb", feature = "vector-lancedb"))]
pub mod optional_engines;
pub mod redb_store;
pub mod sink;
pub mod sqlite;
pub mod vault;

pub use keyring_store::{CredentialScope, KeyringStore};
#[cfg(feature = "analytics-duckdb")]
pub use optional_engines::DuckDbAnalyticsSink;
#[cfg(feature = "vector-lancedb")]
pub use optional_engines::{LanceVectorStore, VectorSearchHit};
pub use redb_store::CursorDedupStore;
pub use sink::{HttpBatchSink, NdjsonFileSink, SinkExportReceipt};
pub use sqlite::{
    AuditChainStatus, AuditLedgerEntry, AuditPayload, IncidentRecord, IncidentStatus, SqliteStore,
    WatchlistEntry,
};
pub use vault::{FsArtifactVault, VaultConfig, VaultStats};
