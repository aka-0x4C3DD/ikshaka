#![forbid(unsafe_code)]
//! Lean operational, cursor, artifact vault, OS keyring, and BYO sink storage for Ikshaka.

mod fs_util;
pub mod keyring_store;
pub mod redb_store;
pub mod sink;
pub mod sqlite;
pub mod vault;

pub use keyring_store::{CredentialScope, KeyringStore};
pub use redb_store::CursorDedupStore;
pub use sink::{HttpBatchSink, NdjsonFileSink, SinkExportReceipt};
pub use sqlite::{
    AuditChainStatus, AuditLedgerEntry, AuditPayload, IncidentRecord, IncidentStatus, SqliteStore,
    WatchlistEntry,
};
pub use vault::{FsArtifactVault, VaultConfig, VaultStats};
