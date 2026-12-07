use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use ikshaka_core::{BusMessage, ContainmentIntent, CoreError, HaltSignal, TriageVerdict};
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use uuid::Uuid;

const OUTBOX_ENTRIES: TableDefinition<u64, &[u8]> = TableDefinition::new("outbox_entries");
const OUTBOX_ID_INDEX: TableDefinition<u128, u64> = TableDefinition::new("outbox_id_index");
const META_TABLE: TableDefinition<&str, u64> = TableDefinition::new("bus_meta");
const P0_DURABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("p0_durable");
const P0_ID_INDEX: TableDefinition<u128, u64> = TableDefinition::new("p0_id_index");
const P1_SPILL: TableDefinition<u64, &[u8]> = TableDefinition::new("p1_spill");

const META_NEXT_OUTBOX_SEQ: &str = "next_outbox_seq";
const META_NEXT_P0_SEQ: &str = "next_p0_seq";
const META_NEXT_P1_SEQ: &str = "next_p1_seq";

/// Durable entry classification inside the `redb` outbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboxKind {
    Stage2Escalation,
    ContainmentCommand,
    CriticalAlert,
    ControlSignal,
}

/// Lifecycle state for an entry persisted in [`DurableOutbox`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboxStatus {
    Pending,
    InFlight,
    Acked,
    AbortedByKillSwitch,
}

/// Payload persisted atomically inside an [`OutboxEntry`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboxPayload {
    Escalation(TriageVerdict),
    Containment(ContainmentIntent),
    BusMessage(BusMessage),
}

/// Persisted escalation or command record stored in `redb`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutboxEntry {
    pub seq: u64,
    pub id: Uuid,
    pub kind: OutboxKind,
    pub status: OutboxStatus,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub halt_signal_id: Option<Uuid>,
    pub payload: OutboxPayload,
}

/// Summary returned after atomically aborting pending outbox items on `KillSwitch`.
#[derive(Debug, Clone, PartialEq)]
pub struct KillSwitchAbortReport {
    pub halt_signal_id: Uuid,
    pub aborted_pending: Vec<OutboxEntry>,
    pub active_in_flight: Vec<OutboxEntry>,
}

/// Durability state for `P0` messages persisted in `redb`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DurableP0Status {
    InRam,
    Spilled,
    Delivered,
    Acked,
}

/// Persisted `P0` bus record ensuring zero drops across bursts and restarts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DurableP0Record {
    pub seq: u64,
    pub status: DurableP0Status,
    pub message: BusMessage,
}

/// Atomic `redb 5.0.1` durable outbox for Stage 1->2 escalations and containment commands.
#[derive(Debug, Clone)]
pub struct DurableOutbox {
    db: Arc<Database>,
}

impl DurableOutbox {
    /// Opens or creates the `redb` outbox database at `path` (directory or file path).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let db = open_database(path.as_ref())?;
        Self::from_database(db)
    }

    /// Wraps an already-open shared `redb::Database` and initializes all bus tables.
    pub(crate) fn from_database(db: Arc<Database>) -> Result<Self, CoreError> {
        init_tables(&db)?;
        Ok(Self { db })
    }

    /// Atomically persists a new pending entry into the durable outbox.
    pub fn enqueue(
        &self,
        kind: OutboxKind,
        payload: OutboxPayload,
    ) -> Result<OutboxEntry, CoreError> {
        let now = Utc::now();
        let entry_id = Uuid::now_v7();
        let write_txn = self.db.begin_write().map_err(storage_err)?;
        let seq = next_seq(&write_txn, META_NEXT_OUTBOX_SEQ)?;
        let entry = OutboxEntry {
            seq,
            id: entry_id,
            kind,
            status: OutboxStatus::Pending,
            created_at: now,
            updated_at: now,
            halt_signal_id: None,
            payload,
        };
        let encoded = encode_json(&entry)?;
        {
            let mut entries = write_txn.open_table(OUTBOX_ENTRIES).map_err(storage_err)?;
            entries
                .insert(seq, encoded.as_slice())
                .map_err(storage_err)?;
            let mut index = write_txn.open_table(OUTBOX_ID_INDEX).map_err(storage_err)?;
            index.insert(entry_id.as_u128(), seq).map_err(storage_err)?;
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(entry)
    }

    /// Convenience helper for atomically enqueuing a Stage 1->2 escalation verdict.
    pub fn enqueue_escalation(&self, verdict: TriageVerdict) -> Result<OutboxEntry, CoreError> {
        self.enqueue(
            OutboxKind::Stage2Escalation,
            OutboxPayload::Escalation(verdict),
        )
    }

    /// Convenience helper for atomically enqueuing a containment command.
    pub fn enqueue_containment(&self, intent: ContainmentIntent) -> Result<OutboxEntry, CoreError> {
        self.enqueue(
            OutboxKind::ContainmentCommand,
            OutboxPayload::Containment(intent),
        )
    }

    /// Atomically claims the oldest `Pending` outbox entry in FIFO order (`Pending -> InFlight`).
    pub fn claim_next(&self) -> Result<Option<OutboxEntry>, CoreError> {
        let write_txn = self.db.begin_write().map_err(storage_err)?;
        let mut selected: Option<OutboxEntry> = None;
        {
            let mut entries = write_txn.open_table(OUTBOX_ENTRIES).map_err(storage_err)?;
            for item in entries.range(..).map_err(storage_err)? {
                let (_, val) = item.map_err(storage_err)?;
                let entry: OutboxEntry = decode_json(val.value())?;
                if entry.status == OutboxStatus::Pending {
                    selected = Some(entry);
                    break;
                }
            }
            if let Some(ref mut entry) = selected {
                entry.status = OutboxStatus::InFlight;
                entry.updated_at = Utc::now();
                let encoded = encode_json(entry)?;
                entries
                    .insert(entry.seq, encoded.as_slice())
                    .map_err(storage_err)?;
            }
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(selected)
    }

    /// Atomically transitions a specific `Pending` entry to `InFlight`.
    pub fn claim(&self, id: Uuid) -> Result<OutboxEntry, CoreError> {
        self.transition_entry(id, |entry| match entry.status {
            OutboxStatus::Pending => {
                entry.status = OutboxStatus::InFlight;
                entry.updated_at = Utc::now();
                Ok(())
            }
            OutboxStatus::AbortedByKillSwitch => Err(CoreError::KillSwitchActive),
            OutboxStatus::InFlight => Err(CoreError::Conflict {
                reason: format!("outbox entry `{id}` is already in flight"),
            }),
            OutboxStatus::Acked => Err(CoreError::Conflict {
                reason: format!("outbox entry `{id}` is already acknowledged"),
            }),
        })
    }

    /// Atomically acknowledges a `Pending` or `InFlight` entry (`-> Acked`).
    pub fn ack(&self, id: Uuid) -> Result<OutboxEntry, CoreError> {
        self.transition_entry(id, |entry| match entry.status {
            OutboxStatus::Pending | OutboxStatus::InFlight => {
                entry.status = OutboxStatus::Acked;
                entry.updated_at = Utc::now();
                Ok(())
            }
            OutboxStatus::AbortedByKillSwitch => Err(CoreError::KillSwitchActive),
            OutboxStatus::Acked => Err(CoreError::Conflict {
                reason: format!("outbox entry `{id}` is already acknowledged"),
            }),
        })
    }

    fn transition_entry<F>(&self, id: Uuid, mutate: F) -> Result<OutboxEntry, CoreError>
    where
        F: FnOnce(&mut OutboxEntry) -> Result<(), CoreError>,
    {
        let write_txn = self.db.begin_write().map_err(storage_err)?;
        let seq = lookup_seq(&write_txn, &OUTBOX_ID_INDEX, id, "outbox_entry")?;
        let updated = {
            let mut entries = write_txn.open_table(OUTBOX_ENTRIES).map_err(storage_err)?;
            let mut entry: OutboxEntry = entries
                .get(seq)
                .map_err(storage_err)?
                .map(|raw| decode_json(raw.value()))
                .transpose()?
                .ok_or_else(|| not_found("outbox_entry", id))?;
            mutate(&mut entry)?;
            let encoded = encode_json(&entry)?;
            entries
                .insert(seq, encoded.as_slice())
                .map_err(storage_err)?;
            entry
        };
        write_txn.commit().map_err(storage_err)?;
        Ok(updated)
    }

    /// Atomically marks every `Pending` entry `AbortedByKillSwitch` and reports any `InFlight` work.
    pub fn abort_pending_on_kill_switch(
        &self,
        halt: &HaltSignal,
    ) -> Result<KillSwitchAbortReport, CoreError> {
        let write_txn = self.db.begin_write().map_err(storage_err)?;
        let now = Utc::now();
        let mut aborted_pending = Vec::new();
        let mut active_in_flight = Vec::new();
        {
            let mut entries = write_txn.open_table(OUTBOX_ENTRIES).map_err(storage_err)?;
            let mut updates = Vec::new();
            for item in entries.range(..).map_err(storage_err)? {
                let (_, val) = item.map_err(storage_err)?;
                let mut entry: OutboxEntry = decode_json(val.value())?;
                match entry.status {
                    OutboxStatus::Pending => {
                        entry.status = OutboxStatus::AbortedByKillSwitch;
                        entry.updated_at = now;
                        entry.halt_signal_id = Some(halt.signal_id);
                        updates.push((entry.seq, encode_json(&entry)?));
                        aborted_pending.push(entry);
                    }
                    OutboxStatus::InFlight => active_in_flight.push(entry),
                    OutboxStatus::Acked | OutboxStatus::AbortedByKillSwitch => {}
                }
            }
            for (seq, encoded) in updates {
                entries
                    .insert(seq, encoded.as_slice())
                    .map_err(storage_err)?;
            }
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(KillSwitchAbortReport {
            halt_signal_id: halt.signal_id,
            aborted_pending,
            active_in_flight,
        })
    }

    /// Returns all un-acked (`Pending` or `InFlight`) entries in strict FIFO `seq` order.
    pub fn recover_unacked(&self) -> Result<Vec<OutboxEntry>, CoreError> {
        let entries = self.all_entries()?;
        Ok(entries
            .into_iter()
            .filter(|entry| matches!(entry.status, OutboxStatus::Pending | OutboxStatus::InFlight))
            .collect())
    }

    /// Resets stale `InFlight` entries from a prior crash back to `Pending` in `seq` order.
    pub fn requeue_in_flight(&self) -> Result<Vec<OutboxEntry>, CoreError> {
        let write_txn = self.db.begin_write().map_err(storage_err)?;
        let now = Utc::now();
        let mut requeued = Vec::new();
        {
            let mut entries = write_txn.open_table(OUTBOX_ENTRIES).map_err(storage_err)?;
            let mut updates = Vec::new();
            for item in entries.range(..).map_err(storage_err)? {
                let (_, val) = item.map_err(storage_err)?;
                let mut entry: OutboxEntry = decode_json(val.value())?;
                if entry.status == OutboxStatus::InFlight {
                    entry.status = OutboxStatus::Pending;
                    entry.updated_at = now;
                    updates.push((entry.seq, encode_json(&entry)?));
                    requeued.push(entry);
                }
            }
            for (seq, encoded) in updates {
                entries
                    .insert(seq, encoded.as_slice())
                    .map_err(storage_err)?;
            }
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(requeued)
    }

    /// Fetches a persisted outbox entry by `Uuid`.
    pub fn get(&self, id: Uuid) -> Result<Option<OutboxEntry>, CoreError> {
        let read_txn = self.db.begin_read().map_err(storage_err)?;
        let index = read_txn.open_table(OUTBOX_ID_INDEX).map_err(storage_err)?;
        let Some(seq_guard) = index.get(id.as_u128()).map_err(storage_err)? else {
            return Ok(None);
        };
        let seq = seq_guard.value();
        let entries = read_txn.open_table(OUTBOX_ENTRIES).map_err(storage_err)?;
        entries
            .get(seq)
            .map_err(storage_err)?
            .map(|val| decode_json(val.value()))
            .transpose()
    }

    /// Returns all persisted outbox entries in ascending `seq` order.
    pub fn all_entries(&self) -> Result<Vec<OutboxEntry>, CoreError> {
        read_all_table(&self.db, &OUTBOX_ENTRIES)
    }

    pub(crate) fn normalize_p0_on_open(&self) -> Result<u64, CoreError> {
        let write_txn = self.db.begin_write().map_err(storage_err)?;
        let mut spilled_count = 0_u64;
        {
            let mut p0_table = write_txn.open_table(P0_DURABLE).map_err(storage_err)?;
            let mut updates = Vec::new();
            for item in p0_table.range(..).map_err(storage_err)? {
                let (_, val) = item.map_err(storage_err)?;
                let mut record: DurableP0Record = decode_json(val.value())?;
                match record.status {
                    DurableP0Status::InRam => {
                        record.status = DurableP0Status::Spilled;
                        updates.push((record.seq, encode_json(&record)?));
                        spilled_count += 1;
                    }
                    DurableP0Status::Spilled => spilled_count += 1,
                    DurableP0Status::Delivered | DurableP0Status::Acked => {}
                }
            }
            for (seq, encoded) in updates {
                p0_table
                    .insert(seq, encoded.as_slice())
                    .map_err(storage_err)?;
            }
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(spilled_count)
    }

    pub(crate) fn insert_p0(
        &self,
        msg: &BusMessage,
        status: DurableP0Status,
    ) -> Result<u64, CoreError> {
        let write_txn = self.db.begin_write().map_err(storage_err)?;
        let seq = next_seq(&write_txn, META_NEXT_P0_SEQ)?;
        let record = DurableP0Record {
            seq,
            status,
            message: msg.clone(),
        };
        let encoded = encode_json(&record)?;
        {
            let mut p0_table = write_txn.open_table(P0_DURABLE).map_err(storage_err)?;
            p0_table
                .insert(seq, encoded.as_slice())
                .map_err(storage_err)?;
            let mut index = write_txn.open_table(P0_ID_INDEX).map_err(storage_err)?;
            index.insert(msg.id.as_u128(), seq).map_err(storage_err)?;
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(seq)
    }

    pub(crate) fn mark_p0_delivered(&self, seq: u64) -> Result<(), CoreError> {
        let write_txn = self.db.begin_write().map_err(storage_err)?;
        {
            let mut p0_table = write_txn.open_table(P0_DURABLE).map_err(storage_err)?;
            let maybe_record: Option<DurableP0Record> = p0_table
                .get(seq)
                .map_err(storage_err)?
                .map(|raw| decode_json(raw.value()))
                .transpose()?;
            if let Some(mut record) = maybe_record
                && matches!(
                    record.status,
                    DurableP0Status::InRam | DurableP0Status::Spilled
                )
            {
                record.status = DurableP0Status::Delivered;
                let encoded = encode_json(&record)?;
                p0_table
                    .insert(seq, encoded.as_slice())
                    .map_err(storage_err)?;
            }
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(())
    }

    pub(crate) fn pop_next_spilled_p0(&self) -> Result<Option<BusMessage>, CoreError> {
        let write_txn = self.db.begin_write().map_err(storage_err)?;
        let mut popped: Option<DurableP0Record> = None;
        {
            let mut p0_table = write_txn.open_table(P0_DURABLE).map_err(storage_err)?;
            for item in p0_table.range(..).map_err(storage_err)? {
                let (_, val) = item.map_err(storage_err)?;
                let record: DurableP0Record = decode_json(val.value())?;
                if record.status == DurableP0Status::Spilled {
                    popped = Some(record);
                    break;
                }
            }
            if let Some(ref mut record) = popped {
                record.status = DurableP0Status::Delivered;
                let encoded = encode_json(record)?;
                p0_table
                    .insert(record.seq, encoded.as_slice())
                    .map_err(storage_err)?;
            }
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(popped.map(|r| r.message))
    }

    pub(crate) fn ack_p0(&self, msg_id: Uuid) -> Result<(), CoreError> {
        let write_txn = self.db.begin_write().map_err(storage_err)?;
        let seq = lookup_seq(&write_txn, &P0_ID_INDEX, msg_id, "p0_message")?;
        {
            let mut p0_table = write_txn.open_table(P0_DURABLE).map_err(storage_err)?;
            let mut record: DurableP0Record = p0_table
                .get(seq)
                .map_err(storage_err)?
                .map(|raw| decode_json(raw.value()))
                .transpose()?
                .ok_or_else(|| not_found("p0_message", msg_id))?;
            record.status = DurableP0Status::Acked;
            let encoded = encode_json(&record)?;
            p0_table
                .insert(seq, encoded.as_slice())
                .map_err(storage_err)?;
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(())
    }

    pub(crate) fn list_p0_records(&self) -> Result<Vec<DurableP0Record>, CoreError> {
        read_all_table(&self.db, &P0_DURABLE)
    }

    pub(crate) fn push_p1_spill(
        &self,
        msg: &BusMessage,
        max_entries: usize,
    ) -> Result<u64, CoreError> {
        let encoded = encode_json(msg)?;
        let write_txn = self.db.begin_write().map_err(storage_err)?;
        let seq = {
            let spill = write_txn.open_table(P1_SPILL).map_err(storage_err)?;
            let current_len = spill.len().map_err(storage_err)?;
            if current_len >= max_entries as u64 {
                return Err(CoreError::CapacityExceeded {
                    resource: "p1_spill_wal".to_owned(),
                    limit: max_entries,
                });
            }
            drop(spill);

            let seq = next_seq(&write_txn, META_NEXT_P1_SEQ)?;
            let mut spill = write_txn.open_table(P1_SPILL).map_err(storage_err)?;
            spill.insert(seq, encoded.as_slice()).map_err(storage_err)?;
            seq
        };
        write_txn.commit().map_err(storage_err)?;
        Ok(seq)
    }

    pub(crate) fn pop_p1_spill(&self) -> Result<Option<BusMessage>, CoreError> {
        let write_txn = self.db.begin_write().map_err(storage_err)?;
        let popped = {
            let mut spill = write_txn.open_table(P1_SPILL).map_err(storage_err)?;
            match spill.pop_first().map_err(storage_err)? {
                Some((_, val)) => Some(decode_json::<BusMessage>(val.value())?),
                None => None,
            }
        };
        write_txn.commit().map_err(storage_err)?;
        Ok(popped)
    }

    pub(crate) fn p1_spill_len(&self) -> Result<u64, CoreError> {
        let read_txn = self.db.begin_read().map_err(storage_err)?;
        let spill = read_txn.open_table(P1_SPILL).map_err(storage_err)?;
        spill.len().map_err(storage_err)
    }
}

pub(crate) fn open_database(path: &Path) -> Result<Arc<Database>, CoreError> {
    if path.as_os_str().is_empty() {
        return Err(CoreError::Validation {
            field: "db_path".to_owned(),
            reason: "must not be empty".to_owned(),
        });
    }

    let resolved: PathBuf = if path.is_dir() {
        path.join("ikshaka-bus.redb")
    } else {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(storage_err)?;
        }
        path.to_path_buf()
    };

    let db = Database::create(&resolved).map_err(storage_err)?;
    restrict_file_permissions(&resolved)?;
    Ok(Arc::new(db))
}

#[cfg(unix)]
fn restrict_file_permissions(path: &Path) -> Result<(), CoreError> {
    use std::os::unix::fs::PermissionsExt;
    let perms = fs::Permissions::from_mode(0o600);
    fs::set_permissions(path, perms).map_err(storage_err)
}

#[cfg(not(unix))]
fn restrict_file_permissions(_path: &Path) -> Result<(), CoreError> {
    Ok(())
}

fn init_tables(db: &Database) -> Result<(), CoreError> {
    let write_txn = db.begin_write().map_err(storage_err)?;
    write_txn.open_table(OUTBOX_ENTRIES).map_err(storage_err)?;
    write_txn.open_table(OUTBOX_ID_INDEX).map_err(storage_err)?;
    write_txn.open_table(META_TABLE).map_err(storage_err)?;
    write_txn.open_table(P0_DURABLE).map_err(storage_err)?;
    write_txn.open_table(P0_ID_INDEX).map_err(storage_err)?;
    write_txn.open_table(P1_SPILL).map_err(storage_err)?;
    write_txn.commit().map_err(storage_err)?;
    Ok(())
}

fn read_all_table<T: DeserializeOwned>(
    db: &Database,
    table_def: &TableDefinition<'_, u64, &[u8]>,
) -> Result<Vec<T>, CoreError> {
    let read_txn = db.begin_read().map_err(storage_err)?;
    let table = read_txn.open_table(*table_def).map_err(storage_err)?;
    let mut rows = Vec::new();
    for item in table.range(..).map_err(storage_err)? {
        let (_, val) = item.map_err(storage_err)?;
        rows.push(decode_json(val.value())?);
    }
    Ok(rows)
}

fn next_seq(write_txn: &redb::WriteTransaction, key: &str) -> Result<u64, CoreError> {
    let mut meta = write_txn.open_table(META_TABLE).map_err(storage_err)?;
    let current = meta
        .get(key)
        .map_err(storage_err)?
        .map_or(1_u64, |guard| guard.value());
    let next = current.checked_add(1).ok_or(CoreError::CapacityExceeded {
        resource: key.to_owned(),
        limit: usize::MAX,
    })?;
    meta.insert(key, next).map_err(storage_err)?;
    Ok(current)
}

fn lookup_seq(
    write_txn: &redb::WriteTransaction,
    index_def: &TableDefinition<'_, u128, u64>,
    id: Uuid,
    entity: &str,
) -> Result<u64, CoreError> {
    let index = write_txn.open_table(*index_def).map_err(storage_err)?;
    let guard = index
        .get(id.as_u128())
        .map_err(storage_err)?
        .ok_or_else(|| not_found(entity, id))?;
    Ok(guard.value())
}

fn encode_json<T: Serialize>(value: &T) -> Result<Vec<u8>, CoreError> {
    serde_json::to_vec(value).map_err(CoreError::from)
}

fn decode_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, CoreError> {
    serde_json::from_slice(bytes).map_err(CoreError::from)
}

fn not_found(entity: &str, id: Uuid) -> CoreError {
    CoreError::NotFound {
        entity: entity.to_owned(),
        id: id.to_string(),
    }
}

pub(crate) fn storage_err(err: impl std::fmt::Display) -> CoreError {
    CoreError::Storage(err.to_string())
}
