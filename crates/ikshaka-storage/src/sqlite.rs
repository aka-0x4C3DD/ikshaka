use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use ikshaka_core::{
    AgentTransportMode, ApprovalScope, ApprovalTicket, ChatboardPost, CoreError,
    DiagnosticArchiveFormat, EntityKind, ExtensionManifest, IocWatchlistProposal, PostProvenance,
    RedactionState, SecurityProfile, Severity, TriageVerdict, WatchlistAction,
    canonical_json_sha256, validate_human_operator_id,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::fs_util::{
    ensure_private_dir, enum_to_str, open_private_rw_file, require_non_blank, set_unix_mode,
    storage_err,
};

const GENESIS_PREV_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const DEFAULT_MAX_TIGHTENING_TTL_SECS: u64 = 86_400;
pub const DEFAULT_MAX_ACTIVE_TIGHTENING: usize = 4_096;

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    tenant_scope TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    verdict_json TEXT,
    event_ids_json TEXT NOT NULL,
    rollback_token TEXT
);

CREATE INDEX IF NOT EXISTS idx_incidents_status_updated
    ON incidents (status, updated_at DESC);

CREATE TABLE IF NOT EXISTS ioc_watchlist (
    proposal_id TEXT PRIMARY KEY,
    proposed_by TEXT NOT NULL,
    action TEXT NOT NULL,
    indicator_kind TEXT NOT NULL,
    indicator_value TEXT NOT NULL,
    ttl_secs INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    reason TEXT NOT NULL,
    approval_ticket_id TEXT,
    CHECK (action != 'suppress_or_whitelist' OR approval_ticket_id IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS idx_watchlist_expires
    ON ioc_watchlist (expires_at, indicator_kind, indicator_value);

CREATE TABLE IF NOT EXISTS chatboard_posts (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    provenance TEXT NOT NULL,
    source_label TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    iocs_json TEXT NOT NULL,
    iocs_text TEXT NOT NULL,
    referenced_events_json TEXT NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS chatboard_posts_fts USING fts5(
    post_id UNINDEXED,
    provenance UNINDEXED,
    source_label,
    title,
    body,
    iocs_text,
    content='chatboard_posts',
    content_rowid='seq'
);

CREATE TRIGGER IF NOT EXISTS chatboard_posts_ai AFTER INSERT ON chatboard_posts BEGIN
    INSERT INTO chatboard_posts_fts(rowid, post_id, provenance, source_label, title, body, iocs_text)
    VALUES (new.seq, new.post_id, new.provenance, new.source_label, new.title, new.body, new.iocs_text);
END;

CREATE TABLE IF NOT EXISTS consumed_watchlist_tickets (
    ticket_id TEXT PRIMARY KEY,
    proposal_id TEXT NOT NULL,
    consumed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_ledger (
    seq_id INTEGER PRIMARY KEY,
    entry_id TEXT NOT NULL UNIQUE,
    recorded_at TEXT NOT NULL,
    event_kind TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentStatus {
    Open,
    Investigating,
    Contained,
    Resolved,
    HumanReviewBacklog,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IncidentRecord {
    pub incident_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub tenant_scope: String,
    pub severity: Severity,
    pub status: IncidentStatus,
    pub title: String,
    pub summary: String,
    pub verdict: Option<TriageVerdict>,
    pub event_ids: Vec<Uuid>,
    pub rollback_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchlistEntry {
    pub proposal_id: Uuid,
    pub proposed_by: PostProvenance,
    pub action: WatchlistAction,
    pub indicator_kind: EntityKind,
    pub indicator_value: String,
    pub ttl_secs: u64,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub reason: String,
    pub approval_ticket_id: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum AuditPayload {
    ApprovalTicket(ApprovalTicket),
    ExtensionManifest(ExtensionManifest),
    SecurityProfileChange {
        previous: SecurityProfile,
        next: SecurityProfile,
        operator_id: String,
        reason: String,
    },
    HybridEgressAttestation {
        request_sha256: String,
        destination_host: String,
        token_count: u64,
        redaction_state: RedactionState,
    },
    DiagnosticBundleExport {
        archive_sha256: String,
        format: DiagnosticArchiveFormat,
        verbose_logs_included: bool,
        total_bytes: u64,
        truncated: bool,
    },
    Stage2GatewayCall {
        session_id: String,
        transport_mode: AgentTransportMode,
        host_os_sandboxed: bool,
        protocol: String,
        method: String,
        arguments_sha256: String,
        decision: String,
        ticket_sha256: Option<String>,
    },
}

impl AuditPayload {
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::ApprovalTicket(_) => "approval_ticket",
            Self::ExtensionManifest(_) => "extension_manifest",
            Self::SecurityProfileChange { .. } => "security_profile_change",
            Self::HybridEgressAttestation { .. } => "hybrid_egress_attestation",
            Self::DiagnosticBundleExport { .. } => "diagnostic_bundle_export",
            Self::Stage2GatewayCall { .. } => "stage2_gateway_call",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLedgerEntry {
    pub seq_id: u64,
    pub entry_id: Uuid,
    pub recorded_at: DateTime<Utc>,
    pub payload: AuditPayload,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainStatus {
    pub entry_count: u64,
    pub head_seq_id: u64,
    pub head_hash: String,
}

pub struct SqliteStore {
    path: PathBuf,
    conn: Mutex<Connection>,
    max_tightening_ttl_secs: u64,
    max_active_tightening: usize,
}

impl SqliteStore {
    /// Opens or initializes the operational SQLite WAL + FTS5 + audit ledger database.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }
        // Pre-create/validate non-symlink regular file atomically with O_NOFOLLOW + 0600 mode.
        drop(open_private_rw_file(&path)?);

        let conn = Connection::open(&path).map_err(|e| storage_err("open sqlite", e))?;
        set_unix_mode(&path, 0o600)?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )
        .map_err(|e| storage_err("configure sqlite pragmas", e))?;
        conn.execute_batch(SCHEMA_SQL)
            .map_err(|e| storage_err("initialize sqlite schema", e))?;

        Ok(Self {
            path,
            conn: Mutex::new(conn),
            max_tightening_ttl_secs: DEFAULT_MAX_TIGHTENING_TTL_SECS,
            max_active_tightening: DEFAULT_MAX_ACTIVE_TIGHTENING,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn with_watchlist_limits(
        mut self,
        max_tightening_ttl_secs: u64,
        max_active_tightening: usize,
    ) -> Result<Self, CoreError> {
        if max_tightening_ttl_secs == 0 {
            return Err(CoreError::Validation {
                field: "max_tightening_ttl_secs".to_owned(),
                reason: "must be positive".to_owned(),
            });
        }
        if max_active_tightening == 0 {
            return Err(CoreError::Validation {
                field: "max_active_tightening".to_owned(),
                reason: "must be positive".to_owned(),
            });
        }
        self.max_tightening_ttl_secs = max_tightening_ttl_secs;
        self.max_active_tightening = max_active_tightening;
        Ok(self)
    }

    pub fn journal_mode(&self) -> Result<String, CoreError> {
        let conn = self.lock_conn()?;
        conn.query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
            .map_err(|e| storage_err("query journal_mode", e))
    }

    pub fn upsert_incident(&self, incident: &IncidentRecord) -> Result<(), CoreError> {
        require_non_blank("tenant_scope", &incident.tenant_scope)?;
        require_non_blank("title", &incident.title)?;
        require_non_blank("summary", &incident.summary)?;

        let conn = self.lock_conn()?;
        let verdict_json = incident
            .verdict
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let event_ids_json = serde_json::to_string(&incident.event_ids)?;

        conn.execute(
            "INSERT INTO incidents (
                incident_id, created_at, updated_at, tenant_scope, severity,
                status, title, summary, verdict_json, event_ids_json, rollback_token
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(incident_id) DO UPDATE SET
                updated_at = excluded.updated_at,
                tenant_scope = excluded.tenant_scope,
                severity = excluded.severity,
                status = excluded.status,
                title = excluded.title,
                summary = excluded.summary,
                verdict_json = excluded.verdict_json,
                event_ids_json = excluded.event_ids_json,
                rollback_token = excluded.rollback_token",
            params![
                incident.incident_id.to_string(),
                fmt_ts(incident.created_at),
                fmt_ts(incident.updated_at),
                incident.tenant_scope,
                enum_to_str(&incident.severity)?,
                enum_to_str(&incident.status)?,
                incident.title,
                incident.summary,
                verdict_json,
                event_ids_json,
                incident.rollback_token,
            ],
        )
        .map_err(|e| storage_err("upsert incident", e))?;
        Ok(())
    }

    pub fn get_incident(&self, incident_id: Uuid) -> Result<Option<IncidentRecord>, CoreError> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT incident_id, created_at, updated_at, tenant_scope, severity,
                    status, title, summary, verdict_json, event_ids_json, rollback_token
             FROM incidents WHERE incident_id = ?1",
            params![incident_id.to_string()],
            row_to_incident,
        )
        .optional()
        .map_err(|e| storage_err("get incident", e))?
        .map_or(Ok(None), |r| r.map(Some))
    }

    pub fn list_incidents(
        &self,
        status: Option<IncidentStatus>,
        limit: usize,
    ) -> Result<Vec<IncidentRecord>, CoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.lock_conn()?;
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut results = Vec::new();
        match status {
            Some(st) => {
                let status_str = enum_to_str(&st)?;
                let mut stmt = conn
                    .prepare(
                        "SELECT incident_id, created_at, updated_at, tenant_scope, severity,
                                status, title, summary, verdict_json, event_ids_json, rollback_token
                         FROM incidents WHERE status = ?1 ORDER BY updated_at DESC LIMIT ?2",
                    )
                    .map_err(|e| storage_err("prepare list_incidents", e))?;
                let rows = stmt
                    .query_map(params![status_str, limit_i64], row_to_incident)
                    .map_err(|e| storage_err("query list_incidents", e))?;
                for row in rows {
                    results.push(row.map_err(|e| storage_err("read incident row", e))??);
                }
            }
            None => {
                let mut stmt = conn
                    .prepare(
                        "SELECT incident_id, created_at, updated_at, tenant_scope, severity,
                                status, title, summary, verdict_json, event_ids_json, rollback_token
                         FROM incidents ORDER BY updated_at DESC LIMIT ?1",
                    )
                    .map_err(|e| storage_err("prepare list_incidents", e))?;
                let rows = stmt
                    .query_map(params![limit_i64], row_to_incident)
                    .map_err(|e| storage_err("query list_incidents", e))?;
                for row in rows {
                    results.push(row.map_err(|e| storage_err("read incident row", e))??);
                }
            }
        }
        Ok(results)
    }

    /// Applies a watchlist proposal, failing closed on any unapproved suppression/whitelisting.
    pub fn apply_watchlist_proposal(
        &self,
        proposal: &IocWatchlistProposal,
        ticket: Option<&ApprovalTicket>,
        now: DateTime<Utc>,
    ) -> Result<WatchlistEntry, CoreError> {
        require_non_blank("indicator_value", &proposal.indicator_value)?;
        require_non_blank("reason", &proposal.reason)?;
        if proposal.ttl_secs == 0 {
            return Err(CoreError::Validation {
                field: "ttl_secs".to_owned(),
                reason: "must be positive".to_owned(),
            });
        }

        if proposal.requires_human_approval() {
            let t = ticket.ok_or_else(|| CoreError::ApprovalDenied {
                reason: "suppress_or_whitelist requires an approved human ApprovalTicket"
                    .to_owned(),
            })?;
            verify_watchlist_ticket(proposal, t, now)?;
        } else if proposal.ttl_secs > self.max_tightening_ttl_secs {
            return Err(CoreError::Validation {
                field: "ttl_secs".to_owned(),
                reason: format!(
                    "tightening ttl_secs {} exceeds cap {}",
                    proposal.ttl_secs, self.max_tightening_ttl_secs
                ),
            });
        }

        let ttl_i64 = i64::try_from(proposal.ttl_secs).map_err(|_| CoreError::Validation {
            field: "ttl_secs".to_owned(),
            reason: "ttl_secs overflows i64".to_owned(),
        })?;
        let expires_at = now
            .checked_add_signed(TimeDelta::seconds(ttl_i64))
            .ok_or_else(|| CoreError::Validation {
                field: "ttl_secs".to_owned(),
                reason: "ttl_secs overflows timestamp".to_owned(),
            })?;

        let approval_ticket_id = if proposal.requires_human_approval() {
            ticket.map(|t| t.ticket_id)
        } else {
            proposal.approval_ticket_id
        };

        let entry = WatchlistEntry {
            proposal_id: proposal.proposal_id,
            proposed_by: proposal.proposed_by,
            action: proposal.action,
            indicator_kind: proposal.indicator_kind,
            indicator_value: proposal.indicator_value.clone(),
            ttl_secs: proposal.ttl_secs,
            created_at: now,
            expires_at,
            reason: proposal.reason.clone(),
            approval_ticket_id,
        };

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| storage_err("begin watchlist tx", e))?;

        if proposal.requires_human_approval() {
            let tid = approval_ticket_id.ok_or_else(|| CoreError::ApprovalDenied {
                reason: "missing ticket_id".to_owned(),
            })?;
            let already_consumed: Option<String> = tx
                .query_row(
                    "SELECT ticket_id FROM consumed_watchlist_tickets WHERE ticket_id = ?1",
                    params![tid.to_string()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| storage_err("check consumed watchlist ticket", e))?;
            if already_consumed.is_some() {
                return Err(CoreError::ApprovalDenied {
                    reason: format!("AllowOnce ticket `{tid}` has already been consumed"),
                });
            }
            tx.execute(
                "INSERT INTO consumed_watchlist_tickets (ticket_id, proposal_id, consumed_at)
                 VALUES (?1, ?2, ?3)",
                params![tid.to_string(), entry.proposal_id.to_string(), fmt_ts(now)],
            )
            .map_err(|e| storage_err("insert consumed watchlist ticket", e))?;
        } else {
            let active_count: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM ioc_watchlist
                     WHERE action = 'add_tightening' AND expires_at > ?1",
                    params![fmt_ts(now)],
                    |row| row.get(0),
                )
                .map_err(|e| storage_err("count active tightening entries", e))?;
            let active_usize = usize::try_from(active_count).unwrap_or(usize::MAX);
            if active_usize >= self.max_active_tightening {
                return Err(CoreError::CapacityExceeded {
                    resource: "ioc_watchlist_tightening".to_owned(),
                    limit: self.max_active_tightening,
                });
            }
        }

        tx.execute(
            "INSERT INTO ioc_watchlist (
                proposal_id, proposed_by, action, indicator_kind, indicator_value,
                ttl_secs, created_at, expires_at, reason, approval_ticket_id
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                entry.proposal_id.to_string(),
                enum_to_str(&entry.proposed_by)?,
                enum_to_str(&entry.action)?,
                enum_to_str(&entry.indicator_kind)?,
                entry.indicator_value,
                ttl_i64,
                fmt_ts(entry.created_at),
                fmt_ts(entry.expires_at),
                entry.reason,
                entry.approval_ticket_id.map(|id| id.to_string()),
            ],
        )
        .map_err(|e| storage_err("insert watchlist entry", e))?;

        tx.commit()
            .map_err(|e| storage_err("commit watchlist tx", e))?;

        Ok(entry)
    }

    pub fn active_watchlist(&self, now: DateTime<Utc>) -> Result<Vec<WatchlistEntry>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT proposal_id, proposed_by, action, indicator_kind, indicator_value,
                        ttl_secs, created_at, expires_at, reason, approval_ticket_id
                 FROM ioc_watchlist
                 WHERE expires_at > ?1
                 ORDER BY created_at DESC",
            )
            .map_err(|e| storage_err("prepare active_watchlist", e))?;
        let rows = stmt
            .query_map(params![fmt_ts(now)], row_to_watchlist)
            .map_err(|e| storage_err("query active_watchlist", e))?;
        let mut entries = Vec::new();
        for row in rows {
            entries.push(row.map_err(|e| storage_err("read watchlist row", e))??);
        }
        Ok(entries)
    }

    pub fn append_chatboard_post(&self, post: &ChatboardPost) -> Result<Uuid, CoreError> {
        require_non_blank("source_label", &post.source_label)?;
        require_non_blank("title", &post.title)?;
        require_non_blank("body", &post.body)?;

        let conn = self.lock_conn()?;
        let res = conn.execute(
            "INSERT INTO chatboard_posts (
                post_id, created_at, provenance, source_label, title, body,
                iocs_json, iocs_text, referenced_events_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                post.post_id.to_string(),
                fmt_ts(post.created_at),
                enum_to_str(&post.provenance)?,
                post.source_label,
                post.title,
                post.body,
                serde_json::to_string(&post.iocs)?,
                post.iocs.join(" "),
                serde_json::to_string(&post.referenced_events)?,
            ],
        );
        match res {
            Ok(_) => Ok(post.post_id),
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE =>
            {
                Err(CoreError::Conflict {
                    reason: format!("chatboard post `{}` already exists", post.post_id),
                })
            }
            Err(e) => Err(storage_err("append chatboard post", e)),
        }
    }

    pub fn search_chatboard_fts(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<ChatboardPost>, CoreError> {
        let fts_query = build_fts5_query(query);
        if fts_query.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.lock_conn()?;
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = conn
            .prepare(
                "SELECT p.post_id, p.created_at, p.provenance, p.source_label,
                        p.title, p.body, p.iocs_json, p.referenced_events_json
                 FROM chatboard_posts_fts f
                 JOIN chatboard_posts p ON p.seq = f.rowid
                 WHERE chatboard_posts_fts MATCH ?1
                 ORDER BY bm25(chatboard_posts_fts), p.seq DESC
                 LIMIT ?2",
            )
            .map_err(|e| storage_err("prepare chatboard fts", e))?;
        let rows = stmt
            .query_map(params![fts_query, limit_i64], row_to_chatboard_post)
            .map_err(|e| storage_err("query chatboard fts", e))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| storage_err("read chatboard row", e))??);
        }
        Ok(out)
    }

    /// Appends an entry onto the SHA-256 hash-chained audit ledger atomically.
    pub fn append_audit_entry(
        &self,
        payload: &AuditPayload,
    ) -> Result<AuditLedgerEntry, CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| storage_err("begin audit transaction", e))?;

        let prev: Option<(i64, String)> = tx
            .query_row(
                "SELECT seq_id, entry_hash FROM audit_ledger ORDER BY seq_id DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| storage_err("read audit head", e))?;

        let (seq_id, prev_hash) = match prev {
            Some((seq, hash)) => {
                let next = u64::try_from(seq)
                    .map_err(|_| storage_err("audit seq", "negative seq_id"))?
                    + 1;
                (next, hash)
            }
            None => (1, GENESIS_PREV_HASH.to_owned()),
        };

        let entry_id = Uuid::now_v7();
        let recorded_at = Utc::now();
        let recorded_at_str = fmt_ts(recorded_at);
        let event_kind = payload.kind_str();
        let payload_json = serde_json::to_string(payload)?;
        let entry_hash = compute_audit_hash(
            seq_id,
            entry_id,
            &recorded_at_str,
            event_kind,
            &payload_json,
            &prev_hash,
        )?;

        tx.execute(
            "INSERT INTO audit_ledger (
                seq_id, entry_id, recorded_at, event_kind, payload_json, prev_hash, entry_hash
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                i64::try_from(seq_id).map_err(|e| storage_err("seq_id overflow", e))?,
                entry_id.to_string(),
                recorded_at_str,
                event_kind,
                payload_json,
                prev_hash,
                entry_hash,
            ],
        )
        .map_err(|e| storage_err("insert audit entry", e))?;
        tx.commit()
            .map_err(|e| storage_err("commit audit entry", e))?;

        Ok(AuditLedgerEntry {
            seq_id,
            entry_id,
            recorded_at,
            payload: payload.clone(),
            prev_hash,
            entry_hash,
        })
    }

    pub fn list_audit_entries(&self) -> Result<Vec<AuditLedgerEntry>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT seq_id, entry_id, recorded_at, payload_json, prev_hash, entry_hash
                 FROM audit_ledger ORDER BY seq_id ASC",
            )
            .map_err(|e| storage_err("prepare list_audit_entries", e))?;
        let rows = stmt
            .query_map([], |row| {
                let seq_raw: i64 = row.get(0)?;
                let entry_id_raw: String = row.get(1)?;
                let recorded_at_raw: String = row.get(2)?;
                let payload_json: String = row.get(3)?;
                let prev_hash: String = row.get(4)?;
                let entry_hash: String = row.get(5)?;
                Ok((
                    seq_raw,
                    entry_id_raw,
                    recorded_at_raw,
                    payload_json,
                    prev_hash,
                    entry_hash,
                ))
            })
            .map_err(|e| storage_err("query audit_ledger", e))?;

        let mut entries = Vec::new();
        for row in rows {
            let (seq_raw, entry_id_raw, recorded_at_raw, payload_json, prev_hash, entry_hash) =
                row.map_err(|e| storage_err("read audit row", e))?;
            entries.push(AuditLedgerEntry {
                seq_id: u64::try_from(seq_raw)
                    .map_err(|_| storage_err("audit seq", "negative seq_id"))?,
                entry_id: parse_uuid(&entry_id_raw)?,
                recorded_at: parse_ts(&recorded_at_raw)?,
                payload: serde_json::from_str(&payload_json)?,
                prev_hash,
                entry_hash,
            });
        }
        Ok(entries)
    }

    /// Walks the entire audit ledger verifying monotonic sequence IDs, linkage, and SHA-256 hashes.
    pub fn verify_chain(&self) -> Result<AuditChainStatus, CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|e| storage_err("begin verify_chain tx", e))?;

        let mut stmt = tx
            .prepare(
                "SELECT seq_id, entry_id, recorded_at, event_kind, payload_json, prev_hash, entry_hash
                 FROM audit_ledger ORDER BY seq_id ASC",
            )
            .map_err(|e| storage_err("prepare verify_chain", e))?;

        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                ))
            })
            .map_err(|e| storage_err("query verify_chain", e))?;

        let mut expected_prev_hash = GENESIS_PREV_HASH.to_owned();
        let mut count = 0u64;

        for (expected_seq, row) in (1u64..).zip(rows) {
            let (
                seq_raw,
                entry_id_raw,
                recorded_at_raw,
                event_kind,
                payload_json,
                prev_hash,
                entry_hash,
            ) = row.map_err(|e| storage_err("read verify row", e))?;

            let seq_id = u64::try_from(seq_raw).map_err(|_| CoreError::IntegrityMismatch {
                expected: expected_seq.to_string(),
                actual: seq_raw.to_string(),
            })?;
            if seq_id != expected_seq {
                return Err(CoreError::IntegrityMismatch {
                    expected: format!("seq_id={expected_seq}"),
                    actual: format!("seq_id={seq_id}"),
                });
            }
            if prev_hash != expected_prev_hash {
                return Err(CoreError::IntegrityMismatch {
                    expected: expected_prev_hash,
                    actual: prev_hash,
                });
            }

            let entry_id = parse_uuid(&entry_id_raw)?;
            let _ = parse_ts(&recorded_at_raw)?;
            let parsed_payload: AuditPayload = serde_json::from_str(&payload_json)?;
            if parsed_payload.kind_str() != event_kind {
                return Err(CoreError::IntegrityMismatch {
                    expected: parsed_payload.kind_str().to_owned(),
                    actual: event_kind,
                });
            }

            let computed = compute_audit_hash(
                seq_id,
                entry_id,
                &recorded_at_raw,
                &event_kind,
                &payload_json,
                &prev_hash,
            )?;
            if computed != entry_hash {
                return Err(CoreError::IntegrityMismatch {
                    expected: computed,
                    actual: entry_hash,
                });
            }

            expected_prev_hash = entry_hash;
            count += 1;
        }

        Ok(AuditChainStatus {
            entry_count: count,
            head_seq_id: count,
            head_hash: expected_prev_hash,
        })
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, CoreError> {
        self.conn
            .lock()
            .map_err(|_| CoreError::Internal("sqlite mutex poisoned".to_owned()))
    }
}

fn verify_watchlist_ticket(
    proposal: &IocWatchlistProposal,
    ticket: &ApprovalTicket,
    now: DateTime<Utc>,
) -> Result<(), CoreError> {
    if ticket.revoked {
        return Err(CoreError::ApprovalDenied {
            reason: "approval ticket has been revoked".to_owned(),
        });
    }
    if now > ticket.expiry_utc {
        return Err(CoreError::ApprovalExpired);
    }
    if !matches!(ticket.scope, ApprovalScope::AllowOnce) {
        return Err(CoreError::ApprovalDenied {
            reason: "watchlist suppression requires ApprovalScope::AllowOnce".to_owned(),
        });
    }
    validate_human_operator_id(&ticket.operator_id)?;
    if let Some(id) = proposal.approval_ticket_id
        && id != ticket.ticket_id
    {
        return Err(CoreError::TicketMismatch {
            reason: "proposal approval_ticket_id mismatch".to_owned(),
        });
    }
    if !matches!(
        ticket.operation_kind.to_ascii_lowercase().as_str(),
        "watchlist.suppress" | "watchlist.whitelist" | "watchlist_suppress" | "watchlist_whitelist"
    ) {
        return Err(CoreError::TicketMismatch {
            reason: format!(
                "ticket operation_kind `{}` does not authorize watchlist suppression",
                ticket.operation_kind
            ),
        });
    }
    if ticket.target != proposal.indicator_value {
        return Err(CoreError::TicketMismatch {
            reason: "ticket target does not match watchlist indicator".to_owned(),
        });
    }
    let expected_args_digest = canonical_json_sha256(&proposal.canonical_approval_arguments())?;
    if ticket.canonical_arguments_digest != expected_args_digest {
        return Err(CoreError::TicketMismatch {
            reason: "ticket canonical_arguments_digest mismatch for watchlist proposal".to_owned(),
        });
    }
    ticket.verify_integrity()
}

fn compute_audit_hash(
    seq_id: u64,
    entry_id: Uuid,
    recorded_at: &str,
    event_kind: &str,
    payload_json: &str,
    prev_hash: &str,
) -> Result<String, CoreError> {
    canonical_json_sha256(&(
        seq_id,
        entry_id,
        recorded_at,
        event_kind,
        payload_json,
        prev_hash,
    ))
}

fn build_fts5_query(raw: &str) -> String {
    raw.split_whitespace()
        .map(|term| format!("\"{}\"", term.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(" ")
}

fn fmt_ts(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

fn parse_ts(raw: &str) -> Result<DateTime<Utc>, CoreError> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| storage_err("parse timestamp", e))
}

fn parse_uuid(raw: &str) -> Result<Uuid, CoreError> {
    Uuid::parse_str(raw).map_err(|e| storage_err("parse uuid", e))
}

fn str_to_enum<T: DeserializeOwned>(raw: String) -> Result<T, CoreError> {
    serde_json::from_value(serde_json::Value::String(raw)).map_err(CoreError::from)
}

fn row_to_incident(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<IncidentRecord, CoreError>> {
    let id_raw: String = row.get(0)?;
    let created_raw: String = row.get(1)?;
    let updated_raw: String = row.get(2)?;
    let tenant_scope: String = row.get(3)?;
    let severity_raw: String = row.get(4)?;
    let status_raw: String = row.get(5)?;
    let title: String = row.get(6)?;
    let summary: String = row.get(7)?;
    let verdict_raw: Option<String> = row.get(8)?;
    let event_ids_raw: String = row.get(9)?;
    let rollback_token: Option<String> = row.get(10)?;

    Ok((|| {
        Ok(IncidentRecord {
            incident_id: parse_uuid(&id_raw)?,
            created_at: parse_ts(&created_raw)?,
            updated_at: parse_ts(&updated_raw)?,
            tenant_scope,
            severity: str_to_enum(severity_raw)?,
            status: str_to_enum(status_raw)?,
            title,
            summary,
            verdict: verdict_raw
                .as_deref()
                .map(serde_json::from_str)
                .transpose()?,
            event_ids: serde_json::from_str(&event_ids_raw)?,
            rollback_token,
        })
    })())
}

fn row_to_watchlist(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<WatchlistEntry, CoreError>> {
    let id_raw: String = row.get(0)?;
    let proposed_by_raw: String = row.get(1)?;
    let action_raw: String = row.get(2)?;
    let kind_raw: String = row.get(3)?;
    let indicator_value: String = row.get(4)?;
    let ttl_raw: i64 = row.get(5)?;
    let created_raw: String = row.get(6)?;
    let expires_raw: String = row.get(7)?;
    let reason: String = row.get(8)?;
    let ticket_raw: Option<String> = row.get(9)?;

    Ok((|| {
        Ok(WatchlistEntry {
            proposal_id: parse_uuid(&id_raw)?,
            proposed_by: str_to_enum(proposed_by_raw)?,
            action: str_to_enum(action_raw)?,
            indicator_kind: str_to_enum(kind_raw)?,
            indicator_value,
            ttl_secs: u64::try_from(ttl_raw)
                .map_err(|_| storage_err("watchlist ttl", "negative ttl"))?,
            created_at: parse_ts(&created_raw)?,
            expires_at: parse_ts(&expires_raw)?,
            reason,
            approval_ticket_id: ticket_raw.as_deref().map(parse_uuid).transpose()?,
        })
    })())
}

fn row_to_chatboard_post(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<ChatboardPost, CoreError>> {
    let id_raw: String = row.get(0)?;
    let created_raw: String = row.get(1)?;
    let provenance_raw: String = row.get(2)?;
    let source_label: String = row.get(3)?;
    let title: String = row.get(4)?;
    let body: String = row.get(5)?;
    let iocs_raw: String = row.get(6)?;
    let refs_raw: String = row.get(7)?;

    Ok((|| {
        Ok(ChatboardPost {
            post_id: parse_uuid(&id_raw)?,
            created_at: parse_ts(&created_raw)?,
            provenance: str_to_enum(provenance_raw)?,
            source_label,
            title,
            body,
            iocs: serde_json::from_str(&iocs_raw)?,
            referenced_events: serde_json::from_str(&refs_raw)?,
        })
    })())
}
