use std::path::Path;

use ikshaka_core::CoreError;
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};

use crate::fs_util::{ensure_private_dir, open_private_rw_file, require_non_blank, storage_err};

const CURSORS_TABLE: TableDefinition<&str, u64> = TableDefinition::new("sensor_cursors");
const DEDUP_KEYS_TABLE: TableDefinition<&str, u64> = TableDefinition::new("dedup_keys");
const DEDUP_ORDER_TABLE: TableDefinition<u64, &str> = TableDefinition::new("dedup_order");
const META_TABLE: TableDefinition<&str, u64> = TableDefinition::new("cursor_dedup_meta");
const NEXT_DEDUP_SEQ_KEY: &str = "next_dedup_seq";

/// Durable `redb` store for monotonic sensor ingest offsets and bounded LRU dedup snapshots.
pub struct CursorDedupStore {
    db: Database,
    max_dedup_entries: usize,
}

impl CursorDedupStore {
    pub fn open(path: impl AsRef<Path>, max_dedup_entries: usize) -> Result<Self, CoreError> {
        if max_dedup_entries == 0 {
            return Err(CoreError::Validation {
                field: "max_dedup_entries".to_owned(),
                reason: "must be positive".to_owned(),
            });
        }
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }
        let file = open_private_rw_file(path)?;

        let db = Database::builder()
            .create_with_backend(redb::backends::FileBackend::new(file))
            .map_err(|e| storage_err("open redb cursor store", e))?;

        let write_txn = db
            .begin_write()
            .map_err(|e| storage_err("begin redb init tx", e))?;
        {
            let _ = write_txn
                .open_table(CURSORS_TABLE)
                .map_err(|e| storage_err("open cursors table", e))?;
            let _ = write_txn
                .open_table(DEDUP_KEYS_TABLE)
                .map_err(|e| storage_err("open dedup_keys table", e))?;
            let _ = write_txn
                .open_table(DEDUP_ORDER_TABLE)
                .map_err(|e| storage_err("open dedup_order table", e))?;
            let _ = write_txn
                .open_table(META_TABLE)
                .map_err(|e| storage_err("open meta table", e))?;
        }
        write_txn
            .commit()
            .map_err(|e| storage_err("commit redb init tx", e))?;

        Ok(Self {
            db,
            max_dedup_entries,
        })
    }

    pub fn advance_cursor(&self, sensor_key: &str, offset: u64) -> Result<u64, CoreError> {
        require_non_blank("sensor_key", sensor_key)?;
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| storage_err("begin cursor write tx", e))?;
        {
            let mut table = write_txn
                .open_table(CURSORS_TABLE)
                .map_err(|e| storage_err("open cursors table", e))?;
            let prev = table
                .get(sensor_key)
                .map_err(|e| storage_err("read cursor", e))?
                .map(|g| g.value());
            if let Some(current) = prev
                && offset < current
            {
                return Err(CoreError::Conflict {
                    reason: format!(
                        "cursor regression rejected for `{sensor_key}`: {offset} < {current}"
                    ),
                });
            }
            table
                .insert(sensor_key, offset)
                .map_err(|e| storage_err("insert cursor", e))?;
        }
        write_txn
            .commit()
            .map_err(|e| storage_err("commit cursor", e))?;
        Ok(offset)
    }

    pub fn get_cursor(&self, sensor_key: &str) -> Result<Option<u64>, CoreError> {
        require_non_blank("sensor_key", sensor_key)?;
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| storage_err("begin cursor read tx", e))?;
        let table = read_txn
            .open_table(CURSORS_TABLE)
            .map_err(|e| storage_err("open cursors table", e))?;
        let val = table
            .get(sensor_key)
            .map_err(|e| storage_err("get cursor", e))?
            .map(|g| g.value());
        Ok(val)
    }

    pub fn list_cursors(&self) -> Result<Vec<(String, u64)>, CoreError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| storage_err("begin cursors list tx", e))?;
        let table = read_txn
            .open_table(CURSORS_TABLE)
            .map_err(|e| storage_err("open cursors table", e))?;
        let mut out = Vec::new();
        for entry in table.iter().map_err(|e| storage_err("iter cursors", e))? {
            let (k, v) = entry.map_err(|e| storage_err("read cursor entry", e))?;
            out.push((k.value().to_owned(), v.value()));
        }
        Ok(out)
    }

    /// Records `key` in the bounded LRU dedup window; returns `true` if previously unseen.
    pub fn record_if_new(&self, key: &str) -> Result<bool, CoreError> {
        require_non_blank("dedup_key", key)?;
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| storage_err("begin dedup write tx", e))?;
        let is_new = {
            let mut meta = write_txn
                .open_table(META_TABLE)
                .map_err(|e| storage_err("open meta table", e))?;
            let mut keys = write_txn
                .open_table(DEDUP_KEYS_TABLE)
                .map_err(|e| storage_err("open dedup_keys", e))?;
            let mut order = write_txn
                .open_table(DEDUP_ORDER_TABLE)
                .map_err(|e| storage_err("open dedup_order", e))?;

            let next_seq = meta
                .get(NEXT_DEDUP_SEQ_KEY)
                .map_err(|e| storage_err("read next_dedup_seq", e))?
                .map_or(1, |g| g.value());

            let existing_seq = keys
                .get(key)
                .map_err(|e| storage_err("lookup dedup key", e))?
                .map(|g| g.value());

            if let Some(old_seq) = existing_seq {
                order
                    .remove(old_seq)
                    .map_err(|e| storage_err("remove old dedup order", e))?;
                order
                    .insert(next_seq, key)
                    .map_err(|e| storage_err("insert refreshed dedup order", e))?;
                keys.insert(key, next_seq)
                    .map_err(|e| storage_err("update dedup key seq", e))?;
                meta.insert(NEXT_DEDUP_SEQ_KEY, next_seq + 1)
                    .map_err(|e| storage_err("update next_dedup_seq", e))?;
                false
            } else {
                order
                    .insert(next_seq, key)
                    .map_err(|e| storage_err("insert dedup order", e))?;
                keys.insert(key, next_seq)
                    .map_err(|e| storage_err("insert dedup key", e))?;
                meta.insert(NEXT_DEDUP_SEQ_KEY, next_seq + 1)
                    .map_err(|e| storage_err("update next_dedup_seq", e))?;

                let limit = self.max_dedup_entries as u64;
                while keys.len().map_err(|e| storage_err("dedup len", e))? > limit {
                    let Some(popped) = order
                        .pop_first()
                        .map_err(|e| storage_err("pop oldest dedup", e))?
                    else {
                        break;
                    };
                    let evicted_key = popped.1.value().to_owned();
                    drop(popped);
                    keys.remove(evicted_key.as_str())
                        .map_err(|e| storage_err("remove evicted dedup key", e))?;
                }
                true
            }
        };
        write_txn
            .commit()
            .map_err(|e| storage_err("commit dedup write tx", e))?;
        Ok(is_new)
    }

    pub fn contains_dedup(&self, key: &str) -> Result<bool, CoreError> {
        require_non_blank("dedup_key", key)?;
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| storage_err("begin dedup read tx", e))?;
        let keys = read_txn
            .open_table(DEDUP_KEYS_TABLE)
            .map_err(|e| storage_err("open dedup_keys", e))?;
        let found = keys
            .get(key)
            .map_err(|e| storage_err("get dedup key", e))?
            .is_some();
        Ok(found)
    }

    pub fn dedup_len(&self) -> Result<usize, CoreError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| storage_err("begin dedup len tx", e))?;
        let keys = read_txn
            .open_table(DEDUP_KEYS_TABLE)
            .map_err(|e| storage_err("open dedup_keys", e))?;
        let len = keys.len().map_err(|e| storage_err("read dedup len", e))?;
        Ok(usize::try_from(len).unwrap_or(usize::MAX))
    }

    pub fn dedup_snapshot(&self) -> Result<Vec<String>, CoreError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| storage_err("begin dedup snapshot tx", e))?;
        let order = read_txn
            .open_table(DEDUP_ORDER_TABLE)
            .map_err(|e| storage_err("open dedup_order", e))?;
        let mut keys = Vec::new();
        for entry in order
            .iter()
            .map_err(|e| storage_err("iter dedup snapshot", e))?
        {
            let (_, val) = entry.map_err(|e| storage_err("read snapshot entry", e))?;
            keys.push(val.value().to_owned());
        }
        Ok(keys)
    }
}
