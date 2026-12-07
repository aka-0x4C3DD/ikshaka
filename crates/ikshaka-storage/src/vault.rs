use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ikshaka_core::{ArtifactId, ArtifactVault, BoxFuture, BusPriority, CoreError};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::fs_util::{ensure_non_symlink, ensure_private_dir, set_unix_mode, storage_err};

// (priority_code, insertion_seq, compressed_byte_len)
const BLOBS_TABLE: TableDefinition<&str, (u8, u64, u64)> = TableDefinition::new("vault_blobs");
const P2_ORDER_TABLE: TableDefinition<u64, &str> = TableDefinition::new("vault_p2_order");
const META_TABLE: TableDefinition<&str, u64> = TableDefinition::new("vault_meta");

const TOTAL_BYTES_KEY: &str = "total_bytes";
const NEXT_SEQ_KEY: &str = "next_seq";
const SHED_P2_COUNT_KEY: &str = "shed_p2_count";

#[derive(Debug, Clone)]
pub struct VaultConfig {
    pub root: PathBuf,
    pub max_bytes: u64,
    pub compression_level: i32,
}

impl VaultConfig {
    pub fn new(root: impl Into<PathBuf>, max_bytes: u64) -> Self {
        Self {
            root: root.into(),
            max_bytes,
            compression_level: 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultStats {
    pub total_bytes: u64,
    pub max_bytes: u64,
    pub high_watermark_bytes: u64,
    pub watermark_reached: bool,
    pub blob_count: u64,
    pub p0_count: u64,
    pub p1_count: u64,
    pub p2_count: u64,
    pub shed_p2_count: u64,
}

struct VaultInner {
    config: VaultConfig,
    blobs_dir: PathBuf,
    index: Database,
    write_lock: Mutex<()>,
}

/// Content-addressed write-once `zstd` + `sha256` artifact vault with `80%` `P2` quota shedding.
#[derive(Clone)]
pub struct FsArtifactVault {
    inner: Arc<VaultInner>,
}

impl FsArtifactVault {
    pub fn open(config: VaultConfig) -> Result<Self, CoreError> {
        if config.max_bytes == 0 {
            return Err(CoreError::Validation {
                field: "max_bytes".to_owned(),
                reason: "vault max_bytes must be positive".to_owned(),
            });
        }
        ensure_private_dir(&config.root)?;
        let blobs_dir = config.root.join("blobs");
        ensure_private_dir(&blobs_dir)?;

        let index_path = config.root.join("vault_index.redb");
        ensure_non_symlink(&index_path)?;
        let index =
            Database::create(&index_path).map_err(|e| storage_err("open vault index", e))?;
        set_unix_mode(&index_path, 0o600)?;

        let write_txn = index
            .begin_write()
            .map_err(|e| storage_err("begin vault init tx", e))?;
        {
            let _ = write_txn
                .open_table(BLOBS_TABLE)
                .map_err(|e| storage_err("open vault_blobs", e))?;
            let _ = write_txn
                .open_table(P2_ORDER_TABLE)
                .map_err(|e| storage_err("open vault_p2_order", e))?;
            let _ = write_txn
                .open_table(META_TABLE)
                .map_err(|e| storage_err("open vault_meta", e))?;
        }
        write_txn
            .commit()
            .map_err(|e| storage_err("commit vault init tx", e))?;

        Ok(Self {
            inner: Arc::new(VaultInner {
                config,
                blobs_dir,
                index,
                write_lock: Mutex::new(()),
            }),
        })
    }

    pub fn blob_path(&self, id: &ArtifactId) -> PathBuf {
        self.inner
            .blobs_dir
            .join(format!("{}.zst", id.hex_digest()))
    }

    pub fn root(&self) -> &Path {
        &self.inner.config.root
    }

    pub fn stats(&self) -> Result<VaultStats, CoreError> {
        self.inner.stats()
    }
}

impl VaultInner {
    fn blob_path_for_hex(&self, hex: &str) -> PathBuf {
        self.blobs_dir.join(format!("{hex}.zst"))
    }

    fn high_watermark(&self) -> u64 {
        ((u128::from(self.config.max_bytes) * 80) / 100).max(1) as u64
    }

    fn stats(&self) -> Result<VaultStats, CoreError> {
        let read_txn = self
            .index
            .begin_read()
            .map_err(|e| storage_err("begin vault stats tx", e))?;
        let meta = read_txn
            .open_table(META_TABLE)
            .map_err(|e| storage_err("open vault_meta", e))?;
        let blobs = read_txn
            .open_table(BLOBS_TABLE)
            .map_err(|e| storage_err("open vault_blobs", e))?;

        let total_bytes = meta
            .get(TOTAL_BYTES_KEY)
            .map_err(|e| storage_err("read total_bytes", e))?
            .map_or(0, |g| g.value());
        let shed_p2_count = meta
            .get(SHED_P2_COUNT_KEY)
            .map_err(|e| storage_err("read shed_p2_count", e))?
            .map_or(0, |g| g.value());

        let (mut p0_count, mut p1_count, mut p2_count) = (0u64, 0u64, 0u64);
        for entry in blobs
            .iter()
            .map_err(|e| storage_err("iter vault_blobs", e))?
        {
            let (_, val) = entry.map_err(|e| storage_err("read blob meta", e))?;
            match val.value().0 {
                0 => p0_count += 1,
                1 => p1_count += 1,
                _ => p2_count += 1,
            }
        }

        let high_watermark_bytes = self.high_watermark();
        Ok(VaultStats {
            total_bytes,
            max_bytes: self.config.max_bytes,
            high_watermark_bytes,
            watermark_reached: total_bytes >= high_watermark_bytes,
            blob_count: p0_count + p1_count + p2_count,
            p0_count,
            p1_count,
            p2_count,
            shed_p2_count,
        })
    }

    fn store_sync(&self, data: &[u8], priority: BusPriority) -> Result<ArtifactId, CoreError> {
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| CoreError::Internal("vault mutex poisoned".to_owned()))?;

        let digest_hex = sha256_hex_digest(data);
        let id = ArtifactId::parse(&format!("sha256:{digest_hex}"))?;
        let target_path = self.blob_path_for_hex(&digest_hex);
        ensure_non_symlink(&target_path)?;
        let req_prio = priority_to_u8(priority);

        // Write-once deduplication: preserve existing blob and promote priority if higher.
        if target_path.exists() {
            let write_txn = self
                .index
                .begin_write()
                .map_err(|e| storage_err("begin vault dedup tx", e))?;
            let found_in_index = {
                let mut blobs = write_txn
                    .open_table(BLOBS_TABLE)
                    .map_err(|e| storage_err("open vault_blobs", e))?;
                let mut p2_order = write_txn
                    .open_table(P2_ORDER_TABLE)
                    .map_err(|e| storage_err("open vault_p2_order", e))?;

                let existing = blobs
                    .get(digest_hex.as_str())
                    .map_err(|e| storage_err("lookup blob meta", e))?
                    .map(|g| g.value());
                if let Some((old_prio, seq, size)) = existing {
                    if req_prio < old_prio {
                        if old_prio == 2 {
                            p2_order
                                .remove(seq)
                                .map_err(|e| storage_err("remove promoted p2 order", e))?;
                        }
                        blobs
                            .insert(digest_hex.as_str(), (req_prio, seq, size))
                            .map_err(|e| storage_err("promote blob priority", e))?;
                    }
                    true
                } else {
                    false
                }
            };
            write_txn
                .commit()
                .map_err(|e| storage_err("commit vault dedup tx", e))?;
            if found_in_index {
                return Ok(id);
            }
        }

        let compressed = zstd::encode_all(data, self.config.compression_level)
            .map_err(|e| storage_err("zstd compress artifact", e))?;
        let compressed_len =
            u64::try_from(compressed.len()).map_err(|e| storage_err("blob length", e))?;

        if compressed_len > self.config.max_bytes {
            return Err(CoreError::CapacityExceeded {
                resource: "artifact_vault".to_owned(),
                limit: usize::try_from(self.config.max_bytes).unwrap_or(usize::MAX),
            });
        }

        let high_watermark = self.high_watermark();
        let mut to_remove = Vec::new();
        let mut temp_written: Option<PathBuf> = None;

        let write_txn = self
            .index
            .begin_write()
            .map_err(|e| storage_err("begin vault store tx", e))?;
        {
            let mut blobs = write_txn
                .open_table(BLOBS_TABLE)
                .map_err(|e| storage_err("open vault_blobs", e))?;
            let mut p2_order = write_txn
                .open_table(P2_ORDER_TABLE)
                .map_err(|e| storage_err("open vault_p2_order", e))?;
            let mut meta = write_txn
                .open_table(META_TABLE)
                .map_err(|e| storage_err("open vault_meta", e))?;

            let mut total_bytes = meta
                .get(TOTAL_BYTES_KEY)
                .map_err(|e| storage_err("read total_bytes", e))?
                .map_or(0, |g| g.value());
            let next_seq = meta
                .get(NEXT_SEQ_KEY)
                .map_err(|e| storage_err("read next_seq", e))?
                .map_or(1, |g| g.value());
            let mut shed_p2_count = meta
                .get(SHED_P2_COUNT_KEY)
                .map_err(|e| storage_err("read shed_p2_count", e))?
                .map_or(0, |g| g.value());

            if total_bytes + compressed_len >= high_watermark {
                tracing::warn!(
                    total_bytes,
                    incoming_bytes = compressed_len,
                    high_watermark,
                    max_bytes = self.config.max_bytes,
                    "artifact vault crossed 80% watermark; shedding oldest P2 blobs"
                );
                while total_bytes + compressed_len >= high_watermark {
                    let Some(oldest) = p2_order
                        .pop_first()
                        .map_err(|e| storage_err("pop oldest p2", e))?
                    else {
                        break;
                    };
                    let old_hex = oldest.1.value().to_owned();
                    drop(oldest);
                    if let Some(removed) = blobs
                        .remove(old_hex.as_str())
                        .map_err(|e| storage_err("remove shed p2", e))?
                    {
                        total_bytes = total_bytes.saturating_sub(removed.value().2);
                        shed_p2_count += 1;
                        to_remove.push(self.blob_path_for_hex(&old_hex));
                    }
                }
            }

            if total_bytes + compressed_len > self.config.max_bytes {
                return Err(CoreError::CapacityExceeded {
                    resource: "artifact_vault".to_owned(),
                    limit: usize::try_from(self.config.max_bytes).unwrap_or(usize::MAX),
                });
            }

            // Write new compressed blob atomically before committing index entry.
            if !target_path.exists() {
                let tmp_path = self
                    .blobs_dir
                    .join(format!(".tmp-{digest_hex}-{}", Uuid::now_v7()));
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp_path)
                    .map_err(|e| storage_err("create temp vault blob", e))?;
                file.write_all(&compressed)
                    .map_err(|e| storage_err("write vault blob", e))?;
                file.sync_all()
                    .map_err(|e| storage_err("sync vault blob", e))?;
                drop(file);
                set_unix_mode(&tmp_path, 0o400)?;
                temp_written = Some(tmp_path);
            }

            if let Some(tmp_path) = temp_written.take() {
                fs::rename(&tmp_path, &target_path).map_err(|e| {
                    let _ = fs::remove_file(&tmp_path);
                    storage_err("commit vault blob rename", e)
                })?;
                set_unix_mode(&target_path, 0o400)?;
            }

            blobs
                .insert(digest_hex.as_str(), (req_prio, next_seq, compressed_len))
                .map_err(|e| storage_err("insert vault blob index", e))?;
            if req_prio == 2 {
                p2_order
                    .insert(next_seq, digest_hex.as_str())
                    .map_err(|e| storage_err("insert p2 order", e))?;
            }
            meta.insert(TOTAL_BYTES_KEY, total_bytes + compressed_len)
                .map_err(|e| storage_err("update total_bytes", e))?;
            meta.insert(NEXT_SEQ_KEY, next_seq + 1)
                .map_err(|e| storage_err("update next_seq", e))?;
            meta.insert(SHED_P2_COUNT_KEY, shed_p2_count)
                .map_err(|e| storage_err("update shed_p2_count", e))?;
        }
        write_txn
            .commit()
            .map_err(|e| storage_err("commit vault store tx", e))?;

        for path in to_remove {
            let _ = remove_blob_file(&path);
        }

        Ok(id)
    }

    fn load_sync(&self, id: &ArtifactId) -> Result<Vec<u8>, CoreError> {
        let path = self.blob_path_for_hex(id.hex_digest());
        ensure_non_symlink(&path)?;
        let compressed = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(CoreError::NotFound {
                    entity: "artifact".to_owned(),
                    id: id.as_str().to_owned(),
                });
            }
            Err(err) => return Err(storage_err("read vault blob", err)),
        };

        let plaintext =
            zstd::decode_all(&compressed[..]).map_err(|_| CoreError::IntegrityMismatch {
                expected: id.as_str().to_owned(),
                actual: "corrupted-zstd-frame".to_owned(),
            })?;

        let actual_id = format!("sha256:{}", sha256_hex_digest(&plaintext));
        if actual_id != id.as_str() {
            return Err(CoreError::IntegrityMismatch {
                expected: id.as_str().to_owned(),
                actual: actual_id,
            });
        }
        Ok(plaintext)
    }

    fn exists_sync(&self, id: &ArtifactId) -> Result<bool, CoreError> {
        let path = self.blob_path_for_hex(id.hex_digest());
        ensure_non_symlink(&path)?;
        if !path.is_file() {
            return Ok(false);
        }
        let read_txn = self
            .index
            .begin_read()
            .map_err(|e| storage_err("begin vault exists tx", e))?;
        let blobs = read_txn
            .open_table(BLOBS_TABLE)
            .map_err(|e| storage_err("open vault_blobs", e))?;
        let indexed = blobs
            .get(id.hex_digest())
            .map_err(|e| storage_err("lookup vault blob", e))?
            .is_some();
        Ok(indexed)
    }
}

impl ArtifactVault for FsArtifactVault {
    fn store<'a>(
        &'a self,
        data: &'a [u8],
        priority: BusPriority,
    ) -> BoxFuture<'a, Result<ArtifactId, CoreError>> {
        let inner = Arc::clone(&self.inner);
        let owned = data.to_vec();
        Box::pin(async move { run_blocking(move || inner.store_sync(&owned, priority)).await })
    }

    fn load<'a>(&'a self, id: &'a ArtifactId) -> BoxFuture<'a, Result<Vec<u8>, CoreError>> {
        let inner = Arc::clone(&self.inner);
        let id = id.clone();
        Box::pin(async move { run_blocking(move || inner.load_sync(&id)).await })
    }

    fn exists<'a>(&'a self, id: &'a ArtifactId) -> BoxFuture<'a, Result<bool, CoreError>> {
        let inner = Arc::clone(&self.inner);
        let id = id.clone();
        Box::pin(async move { run_blocking(move || inner.exists_sync(&id)).await })
    }
}

async fn run_blocking<F, T>(f: F) -> Result<T, CoreError>
where
    F: FnOnce() -> Result<T, CoreError> + Send + 'static,
    T: Send + 'static,
{
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::task::spawn_blocking(f)
            .await
            .map_err(|e| CoreError::Internal(format!("blocking vault task failed: {e}")))?
    } else {
        f()
    }
}

fn sha256_hex_digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn priority_to_u8(priority: BusPriority) -> u8 {
    match priority {
        BusPriority::P0 => 0,
        BusPriority::P1 => 1,
        BusPriority::P2 => 2,
    }
}

fn remove_blob_file(path: &Path) -> std::io::Result<()> {
    #[cfg(not(unix))]
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        perms.set_readonly(false);
        let _ = fs::set_permissions(path, perms);
    }
    fs::remove_file(path)
}
