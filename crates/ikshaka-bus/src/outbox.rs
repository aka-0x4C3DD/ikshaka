use std::collections::BTreeSet;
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
const OUTBOX_PENDING_SEQS: TableDefinition<u64, ()> = TableDefinition::new("outbox_pending_seqs");
const OUTBOX_INFLIGHT_SEQS: TableDefinition<u64, ()> = TableDefinition::new("outbox_inflight_seqs");
const META_TABLE: TableDefinition<&str, u64> = TableDefinition::new("bus_meta");
const P0_DURABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("p0_durable");
const P0_ID_INDEX: TableDefinition<u128, u64> = TableDefinition::new("p0_id_index");
const P0_INRAM_SEQS: TableDefinition<u64, ()> = TableDefinition::new("p0_inram_seqs");
const P0_SPILLED_SEQS: TableDefinition<u64, ()> = TableDefinition::new("p0_spilled_seqs");
const P0_DELIVERED_SEQS: TableDefinition<u64, ()> = TableDefinition::new("p0_delivered_seqs");
const P1_SPILL: TableDefinition<u64, &[u8]> = TableDefinition::new("p1_spill");

const META_NEXT_OUTBOX_SEQ: &str = "next_outbox_seq";
const META_NEXT_P0_SEQ: &str = "next_p0_seq";
const META_NEXT_P1_SEQ: &str = "next_p1_seq";
const META_OUTBOX_ACKED_COUNT: &str = "outbox_acked_count";
const META_P0_ACKED_COUNT: &str = "p0_acked_count";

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

    /// Wraps an already-open shared `redb::Database`, initializes tables, and backfills indexes.
    pub(crate) fn from_database(db: Arc<Database>) -> Result<Self, CoreError> {
        init_and_backfill_tables(&db)?;
        Ok(Self { db })
    }

    #[cfg(test)]
    pub(crate) fn database(&self) -> &Arc<Database> {
        &self.db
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
            let mut pending = write_txn
                .open_table(OUTBOX_PENDING_SEQS)
                .map_err(storage_err)?;
            pending.insert(seq, ()).map_err(storage_err)?;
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
            let mut pending = write_txn
                .open_table(OUTBOX_PENDING_SEQS)
                .map_err(storage_err)?;
            if let Some((seq_guard, _)) = pending.pop_first().map_err(storage_err)? {
                let seq = seq_guard.value();
                let mut entries = write_txn.open_table(OUTBOX_ENTRIES).map_err(storage_err)?;
                let mut entry: OutboxEntry = entries
                    .get(seq)
                    .map_err(storage_err)?
                    .map(|raw| decode_json(raw.value()))
                    .transpose()?
                    .ok_or_else(|| not_found_seq("outbox_entry", seq))?;
                entry.status = OutboxStatus::InFlight;
                entry.updated_at = Utc::now();
                let encoded = encode_json(&entry)?;
                entries
                    .insert(seq, encoded.as_slice())
                    .map_err(storage_err)?;
                let mut inflight = write_txn
                    .open_table(OUTBOX_INFLIGHT_SEQS)
                    .map_err(storage_err)?;
                inflight.insert(seq, ()).map_err(storage_err)?;
                selected = Some(entry);
            }
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(selected)
    }

    /// Atomically transitions a specific `Pending` entry to `InFlight`.
    pub fn claim(&self, id: Uuid) -> Result<OutboxEntry, CoreError> {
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
            match entry.status {
                OutboxStatus::Pending => {
                    entry.status = OutboxStatus::InFlight;
                    entry.updated_at = Utc::now();
                    let encoded = encode_json(&entry)?;
                    entries
                        .insert(seq, encoded.as_slice())
                        .map_err(storage_err)?;
                    let mut pending = write_txn
                        .open_table(OUTBOX_PENDING_SEQS)
                        .map_err(storage_err)?;
                    pending.remove(seq).map_err(storage_err)?;
                    let mut inflight = write_txn
                        .open_table(OUTBOX_INFLIGHT_SEQS)
                        .map_err(storage_err)?;
                    inflight.insert(seq, ()).map_err(storage_err)?;
                    entry
                }
                OutboxStatus::AbortedByKillSwitch => return Err(CoreError::KillSwitchActive),
                OutboxStatus::InFlight => {
                    return Err(CoreError::Conflict {
                        reason: format!("outbox entry `{id}` is already in flight"),
                    });
                }
                OutboxStatus::Acked => {
                    return Err(CoreError::Conflict {
                        reason: format!("outbox entry `{id}` is already acknowledged"),
                    });
                }
            }
        };
        write_txn.commit().map_err(storage_err)?;
        Ok(updated)
    }

    /// Atomically acknowledges and compacts a `Pending` or `InFlight` entry (`-> Acked`).
    pub fn ack(&self, id: Uuid) -> Result<OutboxEntry, CoreError> {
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
            match entry.status {
                OutboxStatus::Pending | OutboxStatus::InFlight => {
                    entry.status = OutboxStatus::Acked;
                    entry.updated_at = Utc::now();
                    entries.remove(seq).map_err(storage_err)?;
                    drop(entries);

                    let mut index = write_txn.open_table(OUTBOX_ID_INDEX).map_err(storage_err)?;
                    index.remove(id.as_u128()).map_err(storage_err)?;
                    let mut pending = write_txn
                        .open_table(OUTBOX_PENDING_SEQS)
                        .map_err(storage_err)?;
                    pending.remove(seq).map_err(storage_err)?;
                    let mut inflight = write_txn
                        .open_table(OUTBOX_INFLIGHT_SEQS)
                        .map_err(storage_err)?;
                    inflight.remove(seq).map_err(storage_err)?;
                    increment_counter(&write_txn, META_OUTBOX_ACKED_COUNT, 1)?;
                    entry
                }
                OutboxStatus::AbortedByKillSwitch => return Err(CoreError::KillSwitchActive),
                OutboxStatus::Acked => {
                    return Err(CoreError::Conflict {
                        reason: format!("outbox entry `{id}` is already acknowledged"),
                    });
                }
            }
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
            let mut pending = write_txn
                .open_table(OUTBOX_PENDING_SEQS)
                .map_err(storage_err)?;
            let mut entries = write_txn.open_table(OUTBOX_ENTRIES).map_err(storage_err)?;

            while let Some((seq_guard, _)) = pending.pop_first().map_err(storage_err)? {
                let seq = seq_guard.value();
                let mut entry: OutboxEntry = entries
                    .get(seq)
                    .map_err(storage_err)?
                    .map(|raw| decode_json(raw.value()))
                    .transpose()?
                    .ok_or_else(|| not_found_seq("outbox_entry", seq))?;
                entry.status = OutboxStatus::AbortedByKillSwitch;
                entry.updated_at = now;
                entry.halt_signal_id = Some(halt.signal_id);
                let encoded = encode_json(&entry)?;
                entries
                    .insert(seq, encoded.as_slice())
                    .map_err(storage_err)?;
                aborted_pending.push(entry);
            }

            let inflight = write_txn
                .open_table(OUTBOX_INFLIGHT_SEQS)
                .map_err(storage_err)?;
            for item in inflight.range(..).map_err(storage_err)? {
                let (seq_guard, _) = item.map_err(storage_err)?;
                let seq = seq_guard.value();
                if let Some(raw) = entries.get(seq).map_err(storage_err)? {
                    active_in_flight.push(decode_json(raw.value())?);
                }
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
        let read_txn = self.db.begin_read().map_err(storage_err)?;
        let pending = read_txn
            .open_table(OUTBOX_PENDING_SEQS)
            .map_err(storage_err)?;
        let inflight = read_txn
            .open_table(OUTBOX_INFLIGHT_SEQS)
            .map_err(storage_err)?;
        let entries = read_txn.open_table(OUTBOX_ENTRIES).map_err(storage_err)?;

        let mut active_seqs = BTreeSet::new();
        for item in pending.range(..).map_err(storage_err)? {
            let (seq_guard, _) = item.map_err(storage_err)?;
            active_seqs.insert(seq_guard.value());
        }
        for item in inflight.range(..).map_err(storage_err)? {
            let (seq_guard, _) = item.map_err(storage_err)?;
            active_seqs.insert(seq_guard.value());
        }

        let mut unacked = Vec::with_capacity(active_seqs.len());
        for seq in active_seqs {
            if let Some(raw) = entries.get(seq).map_err(storage_err)? {
                unacked.push(decode_json(raw.value())?);
            }
        }
        Ok(unacked)
    }

    /// Resets stale `InFlight` entries from a prior crash back to `Pending` in `seq` order.
    pub fn requeue_in_flight(&self) -> Result<Vec<OutboxEntry>, CoreError> {
        let write_txn = self.db.begin_write().map_err(storage_err)?;
        let now = Utc::now();
        let mut requeued = Vec::new();
        {
            let mut inflight = write_txn
                .open_table(OUTBOX_INFLIGHT_SEQS)
                .map_err(storage_err)?;
            let mut pending = write_txn
                .open_table(OUTBOX_PENDING_SEQS)
                .map_err(storage_err)?;
            let mut entries = write_txn.open_table(OUTBOX_ENTRIES).map_err(storage_err)?;

            while let Some((seq_guard, _)) = inflight.pop_first().map_err(storage_err)? {
                let seq = seq_guard.value();
                let mut entry: OutboxEntry = entries
                    .get(seq)
                    .map_err(storage_err)?
                    .map(|raw| decode_json(raw.value()))
                    .transpose()?
                    .ok_or_else(|| not_found_seq("outbox_entry", seq))?;
                entry.status = OutboxStatus::Pending;
                entry.updated_at = now;
                let encoded = encode_json(&entry)?;
                entries
                    .insert(seq, encoded.as_slice())
                    .map_err(storage_err)?;
                pending.insert(seq, ()).map_err(storage_err)?;
                requeued.push(entry);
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

    /// Returns all currently retained (non-compacted) outbox entries in ascending `seq` order.
    pub fn all_entries(&self) -> Result<Vec<OutboxEntry>, CoreError> {
        read_all_table(&self.db, &OUTBOX_ENTRIES)
    }

    /// Returns count of active (`Pending` + `InFlight`) entries in the outbox.
    pub fn active_count(&self) -> Result<u64, CoreError> {
        let read_txn = self.db.begin_read().map_err(storage_err)?;
        let pending_len = read_txn
            .open_table(OUTBOX_PENDING_SEQS)
            .map_err(storage_err)?
            .len()
            .map_err(storage_err)?;
        let inflight_len = read_txn
            .open_table(OUTBOX_INFLIGHT_SEQS)
            .map_err(storage_err)?
            .len()
            .map_err(storage_err)?;
        Ok(pending_len + inflight_len)
    }

    /// Returns total number of acknowledged & compacted outbox entries.
    pub fn acked_count(&self) -> Result<u64, CoreError> {
        read_counter(&self.db, META_OUTBOX_ACKED_COUNT)
    }

    pub(crate) fn normalize_p0_on_open(&self) -> Result<u64, CoreError> {
        let write_txn = self.db.begin_write().map_err(storage_err)?;
        let spilled_len = {
            let mut p0_table = write_txn.open_table(P0_DURABLE).map_err(storage_err)?;
            let mut inram = write_txn.open_table(P0_INRAM_SEQS).map_err(storage_err)?;
            let mut delivered = write_txn
                .open_table(P0_DELIVERED_SEQS)
                .map_err(storage_err)?;
            let mut spilled = write_txn.open_table(P0_SPILLED_SEQS).map_err(storage_err)?;

            requeue_p0_seq_table(&mut inram, &mut spilled, &mut p0_table)?;
            requeue_p0_seq_table(&mut delivered, &mut spilled, &mut p0_table)?;
            spilled.len().map_err(storage_err)?
        };
        write_txn.commit().map_err(storage_err)?;
        Ok(spilled_len)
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
            match status {
                DurableP0Status::InRam => {
                    write_txn
                        .open_table(P0_INRAM_SEQS)
                        .map_err(storage_err)?
                        .insert(seq, ())
                        .map_err(storage_err)?;
                }
                DurableP0Status::Spilled => {
                    write_txn
                        .open_table(P0_SPILLED_SEQS)
                        .map_err(storage_err)?
                        .insert(seq, ())
                        .map_err(storage_err)?;
                }
                DurableP0Status::Delivered => {
                    write_txn
                        .open_table(P0_DELIVERED_SEQS)
                        .map_err(storage_err)?
                        .insert(seq, ())
                        .map_err(storage_err)?;
                }
                DurableP0Status::Acked => {}
            }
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
                write_txn
                    .open_table(P0_INRAM_SEQS)
                    .map_err(storage_err)?
                    .remove(seq)
                    .map_err(storage_err)?;
                write_txn
                    .open_table(P0_SPILLED_SEQS)
                    .map_err(storage_err)?
                    .remove(seq)
                    .map_err(storage_err)?;
                write_txn
                    .open_table(P0_DELIVERED_SEQS)
                    .map_err(storage_err)?
                    .insert(seq, ())
                    .map_err(storage_err)?;
            }
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(())
    }

    pub(crate) fn pop_next_spilled_p0(&self) -> Result<Option<BusMessage>, CoreError> {
        let write_txn = self.db.begin_write().map_err(storage_err)?;
        let mut popped: Option<BusMessage> = None;
        {
            let mut spilled = write_txn.open_table(P0_SPILLED_SEQS).map_err(storage_err)?;
            if let Some((seq_guard, _)) = spilled.pop_first().map_err(storage_err)? {
                let seq = seq_guard.value();
                let mut p0_table = write_txn.open_table(P0_DURABLE).map_err(storage_err)?;
                let mut record: DurableP0Record = p0_table
                    .get(seq)
                    .map_err(storage_err)?
                    .map(|raw| decode_json(raw.value()))
                    .transpose()?
                    .ok_or_else(|| not_found_seq("p0_message", seq))?;
                record.status = DurableP0Status::Delivered;
                let encoded = encode_json(&record)?;
                p0_table
                    .insert(seq, encoded.as_slice())
                    .map_err(storage_err)?;
                write_txn
                    .open_table(P0_DELIVERED_SEQS)
                    .map_err(storage_err)?
                    .insert(seq, ())
                    .map_err(storage_err)?;
                popped = Some(record.message);
            }
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(popped)
    }

    pub(crate) fn ack_p0(&self, msg_id: Uuid) -> Result<(), CoreError> {
        let write_txn = self.db.begin_write().map_err(storage_err)?;
        let seq = lookup_seq(&write_txn, &P0_ID_INDEX, msg_id, "p0_message")?;
        {
            let mut p0_table = write_txn.open_table(P0_DURABLE).map_err(storage_err)?;
            let existed = p0_table.remove(seq).map_err(storage_err)?.is_some();
            if !existed {
                return Err(not_found("p0_message", msg_id));
            }
            drop(p0_table);

            write_txn
                .open_table(P0_ID_INDEX)
                .map_err(storage_err)?
                .remove(msg_id.as_u128())
                .map_err(storage_err)?;
            write_txn
                .open_table(P0_INRAM_SEQS)
                .map_err(storage_err)?
                .remove(seq)
                .map_err(storage_err)?;
            write_txn
                .open_table(P0_SPILLED_SEQS)
                .map_err(storage_err)?
                .remove(seq)
                .map_err(storage_err)?;
            write_txn
                .open_table(P0_DELIVERED_SEQS)
                .map_err(storage_err)?
                .remove(seq)
                .map_err(storage_err)?;
            increment_counter(&write_txn, META_P0_ACKED_COUNT, 1)?;
        }
        write_txn.commit().map_err(storage_err)?;
        Ok(())
    }

    pub(crate) fn list_p0_records(&self) -> Result<Vec<DurableP0Record>, CoreError> {
        read_all_table(&self.db, &P0_DURABLE)
    }

    pub(crate) fn p0_active_count(&self) -> Result<u64, CoreError> {
        let read_txn = self.db.begin_read().map_err(storage_err)?;
        read_txn
            .open_table(P0_DURABLE)
            .map_err(storage_err)?
            .len()
            .map_err(storage_err)
    }

    pub(crate) fn p0_acked_count(&self) -> Result<u64, CoreError> {
        read_counter(&self.db, META_P0_ACKED_COUNT)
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

fn init_and_backfill_tables(db: &Database) -> Result<(), CoreError> {
    let write_txn = db.begin_write().map_err(storage_err)?;
    {
        let mut outbox_entries = write_txn.open_table(OUTBOX_ENTRIES).map_err(storage_err)?;
        let mut outbox_id_index = write_txn.open_table(OUTBOX_ID_INDEX).map_err(storage_err)?;
        let mut pending_seqs = write_txn
            .open_table(OUTBOX_PENDING_SEQS)
            .map_err(storage_err)?;
        let mut inflight_seqs = write_txn
            .open_table(OUTBOX_INFLIGHT_SEQS)
            .map_err(storage_err)?;
        let _ = write_txn.open_table(META_TABLE).map_err(storage_err)?;
        let mut p0_table = write_txn.open_table(P0_DURABLE).map_err(storage_err)?;
        let mut p0_id_index = write_txn.open_table(P0_ID_INDEX).map_err(storage_err)?;
        let mut p0_inram_seqs = write_txn.open_table(P0_INRAM_SEQS).map_err(storage_err)?;
        let mut p0_spilled_seqs = write_txn.open_table(P0_SPILLED_SEQS).map_err(storage_err)?;
        let mut p0_delivered_seqs = write_txn
            .open_table(P0_DELIVERED_SEQS)
            .map_err(storage_err)?;
        let _ = write_txn.open_table(P1_SPILL).map_err(storage_err)?;

        // Backfill secondary outbox sequence indexes if empty while base table has rows.
        if !outbox_entries.is_empty().map_err(storage_err)?
            && pending_seqs.is_empty().map_err(storage_err)?
            && inflight_seqs.is_empty().map_err(storage_err)?
        {
            let mut acked_to_compact = Vec::new();
            for item in outbox_entries.range(..).map_err(storage_err)? {
                let (_, val) = item.map_err(storage_err)?;
                let entry: OutboxEntry = decode_json(val.value())?;
                match entry.status {
                    OutboxStatus::Pending => {
                        pending_seqs.insert(entry.seq, ()).map_err(storage_err)?;
                    }
                    OutboxStatus::InFlight => {
                        inflight_seqs.insert(entry.seq, ()).map_err(storage_err)?;
                    }
                    OutboxStatus::Acked => {
                        acked_to_compact.push((entry.seq, entry.id.as_u128()));
                    }
                    OutboxStatus::AbortedByKillSwitch => {}
                }
            }
            let compacted = acked_to_compact.len() as u64;
            for (seq, id_u128) in acked_to_compact {
                outbox_entries.remove(seq).map_err(storage_err)?;
                outbox_id_index.remove(id_u128).map_err(storage_err)?;
            }
            if compacted > 0 {
                increment_counter(&write_txn, META_OUTBOX_ACKED_COUNT, compacted)?;
            }
        }

        // Backfill secondary P0 sequence indexes if empty while base table has rows.
        if !p0_table.is_empty().map_err(storage_err)?
            && p0_inram_seqs.is_empty().map_err(storage_err)?
            && p0_spilled_seqs.is_empty().map_err(storage_err)?
            && p0_delivered_seqs.is_empty().map_err(storage_err)?
        {
            let mut acked_to_compact = Vec::new();
            for item in p0_table.range(..).map_err(storage_err)? {
                let (_, val) = item.map_err(storage_err)?;
                let record: DurableP0Record = decode_json(val.value())?;
                match record.status {
                    DurableP0Status::InRam => {
                        p0_inram_seqs.insert(record.seq, ()).map_err(storage_err)?;
                    }
                    DurableP0Status::Spilled => {
                        p0_spilled_seqs
                            .insert(record.seq, ())
                            .map_err(storage_err)?;
                    }
                    DurableP0Status::Delivered => {
                        p0_delivered_seqs
                            .insert(record.seq, ())
                            .map_err(storage_err)?;
                    }
                    DurableP0Status::Acked => {
                        acked_to_compact.push((record.seq, record.message.id.as_u128()));
                    }
                }
            }
            let compacted = acked_to_compact.len() as u64;
            for (seq, id_u128) in acked_to_compact {
                p0_table.remove(seq).map_err(storage_err)?;
                p0_id_index.remove(id_u128).map_err(storage_err)?;
            }
            if compacted > 0 {
                increment_counter(&write_txn, META_P0_ACKED_COUNT, compacted)?;
            }
        }
    }
    write_txn.commit().map_err(storage_err)?;
    Ok(())
}

fn requeue_p0_seq_table(
    source_seqs: &mut redb::Table<'_, u64, ()>,
    spilled_seqs: &mut redb::Table<'_, u64, ()>,
    p0_table: &mut redb::Table<'_, u64, &[u8]>,
) -> Result<(), CoreError> {
    while let Some((seq_guard, _)) = source_seqs.pop_first().map_err(storage_err)? {
        let seq = seq_guard.value();
        let maybe_record: Option<DurableP0Record> = p0_table
            .get(seq)
            .map_err(storage_err)?
            .map(|raw| decode_json(raw.value()))
            .transpose()?;
        if let Some(mut record) = maybe_record {
            record.status = DurableP0Status::Spilled;
            let encoded = encode_json(&record)?;
            p0_table
                .insert(seq, encoded.as_slice())
                .map_err(storage_err)?;
            spilled_seqs.insert(seq, ()).map_err(storage_err)?;
        }
    }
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

fn increment_counter(
    write_txn: &redb::WriteTransaction,
    key: &str,
    delta: u64,
) -> Result<(), CoreError> {
    let mut meta = write_txn.open_table(META_TABLE).map_err(storage_err)?;
    let current = meta
        .get(key)
        .map_err(storage_err)?
        .map_or(0_u64, |guard| guard.value());
    let next = current.saturating_add(delta);
    meta.insert(key, next).map_err(storage_err)?;
    Ok(())
}

fn read_counter(db: &Database, key: &str) -> Result<u64, CoreError> {
    let read_txn = db.begin_read().map_err(storage_err)?;
    let meta = read_txn.open_table(META_TABLE).map_err(storage_err)?;
    Ok(meta
        .get(key)
        .map_err(storage_err)?
        .map_or(0_u64, |guard| guard.value()))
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

fn not_found_seq(entity: &str, seq: u64) -> CoreError {
    CoreError::NotFound {
        entity: entity.to_owned(),
        id: format!("seq:{seq}"),
    }
}

pub(crate) fn storage_err(err: impl std::fmt::Display) -> CoreError {
    CoreError::Storage(err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ikshaka_core::{BusPayload, BusPriority, TriageOutcome};

    fn test_db_path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("ikshaka-outbox-{label}-{}", Uuid::now_v7()))
    }

    #[test]
    fn secondary_indexes_backfill_automatically_on_reopen_if_cleared() {
        let dir = test_db_path("backfill");
        let outbox = DurableOutbox::open(&dir).expect("open");

        let e1 = outbox
            .enqueue_escalation(TriageVerdict {
                verdict_id: Uuid::now_v7(),
                event_ids: vec![Uuid::now_v7()],
                snapshot_id: None,
                outcome: TriageOutcome::EscalateStage2,
                confidence: 0.9,
                model_id: "kev-4b".to_owned(),
                calibrated: true,
                prompt_sha256: "a".repeat(64),
                rule_ids: vec!["R1".to_owned()],
                rationale: "test".to_owned(),
                created_at: Utc::now(),
            })
            .expect("enqueue e1");

        let p0_msg = BusMessage::new(
            BusPriority::P0,
            BusPayload::TelemetryShed {
                dropped_count: 1,
                reason: "test".to_owned(),
            },
        );
        outbox
            .insert_p0(&p0_msg, DurableP0Status::Spilled)
            .expect("insert p0");

        // Simulate a legacy DB without secondary index rows by clearing index tables.
        {
            let write_txn = outbox.database().begin_write().expect("begin write");
            while write_txn
                .open_table(OUTBOX_PENDING_SEQS)
                .unwrap()
                .pop_first()
                .unwrap()
                .is_some()
            {}
            while write_txn
                .open_table(P0_SPILLED_SEQS)
                .unwrap()
                .pop_first()
                .unwrap()
                .is_some()
            {}
            write_txn.commit().expect("commit cleared indexes");
        }
        drop(outbox);

        let reopened = DurableOutbox::open(&dir).expect("reopen with backfill");
        let recovered = reopened.recover_unacked().expect("recover unacked");
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].id, e1.id);

        let spilled = reopened
            .pop_next_spilled_p0()
            .expect("pop spilled")
            .expect("p0 msg");
        assert_eq!(spilled.id, p0_msg.id);

        let _ = fs::remove_dir_all(&dir);
    }
}
