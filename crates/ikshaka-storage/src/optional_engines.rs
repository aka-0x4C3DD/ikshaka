#[cfg(feature = "analytics-duckdb")]
mod duckdb_sink {
    use std::path::Path;
    use std::sync::Mutex;

    use arrow::record_batch::RecordBatch;
    use duckdb::{Connection, params};
    use ikshaka_core::{CoreError, EventEnvelope};

    use crate::fs_util::{
        ensure_non_symlink, ensure_private_dir, enum_to_str, set_unix_mode, storage_err,
    };

    const DUCKDB_SCHEMA: &str = r#"
        CREATE TABLE IF NOT EXISTS events (
            event_id VARCHAR PRIMARY KEY,
            schema_version INTEGER NOT NULL,
            ingest_ts VARCHAR NOT NULL,
            source_kind VARCHAR NOT NULL,
            source_instance VARCHAR NOT NULL,
            tenant_scope VARCHAR NOT NULL,
            severity VARCHAR NOT NULL,
            confidence DOUBLE NOT NULL,
            integrity_sha256 VARCHAR NOT NULL
        );
    "#;

    /// Optional embedded DuckDB analytical sink persisting `EventEnvelope` rows and querying Arrow batches.
    pub struct DuckDbAnalyticsSink {
        conn: Mutex<Connection>,
    }

    impl DuckDbAnalyticsSink {
        pub fn open(path: impl AsRef<Path>) -> Result<Self, CoreError> {
            let path = path.as_ref();
            if let Some(parent) = path.parent() {
                ensure_private_dir(parent)?;
            }
            ensure_non_symlink(path)?;
            let conn = Connection::open(path).map_err(|e| storage_err("open duckdb", e))?;
            set_unix_mode(path, 0o600)?;
            Self::init_conn(conn)
        }

        pub fn open_in_memory() -> Result<Self, CoreError> {
            let conn =
                Connection::open_in_memory().map_err(|e| storage_err("open duckdb memory", e))?;
            Self::init_conn(conn)
        }

        fn init_conn(conn: Connection) -> Result<Self, CoreError> {
            conn.execute_batch(DUCKDB_SCHEMA)
                .map_err(|e| storage_err("init duckdb schema", e))?;
            Ok(Self {
                conn: Mutex::new(conn),
            })
        }

        pub fn ingest_batch(&self, events: &[EventEnvelope]) -> Result<usize, CoreError> {
            for event in events {
                event.verify_integrity()?;
            }
            if events.is_empty() {
                return Ok(0);
            }

            let mut conn = self
                .conn
                .lock()
                .map_err(|_| CoreError::Internal("duckdb mutex poisoned".to_owned()))?;
            let tx = conn
                .transaction()
                .map_err(|e| storage_err("begin duckdb tx", e))?;
            let mut inserted = 0usize;
            {
                let mut stmt = tx
                    .prepare(
                        "INSERT INTO events (
                            event_id, schema_version, ingest_ts, source_kind,
                            source_instance, tenant_scope, severity, confidence, integrity_sha256
                         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                         ON CONFLICT (event_id) DO NOTHING",
                    )
                    .map_err(|e| storage_err("prepare duckdb insert", e))?;
                for event in events {
                    let changed = stmt
                        .execute(params![
                            event.event_id.to_string(),
                            i32::from(event.schema_version),
                            event.ingest_ts.to_rfc3339(),
                            enum_to_str(&event.source_kind)?,
                            event.source_instance,
                            event.tenant_scope,
                            enum_to_str(&event.severity)?,
                            event.confidence,
                            event.integrity_sha256,
                        ])
                        .map_err(|e| storage_err("insert duckdb event", e))?;
                    inserted += changed;
                }
            }
            tx.commit()
                .map_err(|e| storage_err("commit duckdb tx", e))?;
            Ok(inserted)
        }

        pub fn query_severity_counts_arrow(&self) -> Result<Vec<RecordBatch>, CoreError> {
            let conn = self
                .conn
                .lock()
                .map_err(|_| CoreError::Internal("duckdb mutex poisoned".to_owned()))?;
            let mut stmt = conn
                .prepare(
                    "SELECT severity, COUNT(*) AS event_count
                     FROM events
                     GROUP BY severity
                     ORDER BY severity ASC",
                )
                .map_err(|e| storage_err("prepare duckdb arrow query", e))?;
            let batches: Vec<RecordBatch> = stmt
                .query_arrow([])
                .map_err(|e| storage_err("execute duckdb arrow query", e))?
                .collect();
            Ok(batches)
        }
    }
}

#[cfg(feature = "analytics-duckdb")]
pub use duckdb_sink::DuckDbAnalyticsSink;

#[cfg(feature = "vector-lancedb")]
mod lance_store {
    use std::path::Path;
    use std::sync::Arc;

    use ikshaka_core::CoreError;
    use lancedb::arrow::SendableRecordBatchStreamExt;
    use lancedb::arrow::arrow_array::cast::AsArray;
    use lancedb::arrow::arrow_array::types::Float32Type;
    use lancedb::arrow::arrow_array::{FixedSizeListArray, RecordBatch, StringArray};
    use lancedb::arrow::arrow_schema::{DataType, Field, Schema};
    use lancedb::query::{ExecutableQuery, QueryBase};
    use lancedb::{Connection, connect};

    use crate::fs_util::{ensure_private_dir, require_non_blank, storage_err};

    #[derive(Debug, Clone, PartialEq)]
    pub struct VectorSearchHit {
        pub event_id: String,
        pub tenant_scope: String,
        pub distance: f32,
    }

    /// Optional embedded LanceDB vector store for similarity hunting over event/entity embeddings.
    pub struct LanceVectorStore {
        db: Connection,
        dim: usize,
    }

    impl LanceVectorStore {
        pub async fn connect(path: impl AsRef<Path>, dim: usize) -> Result<Self, CoreError> {
            if dim == 0 {
                return Err(CoreError::Validation {
                    field: "dim".to_owned(),
                    reason: "embedding dimension must be positive".to_owned(),
                });
            }
            let dir = path.as_ref();
            ensure_private_dir(dir)?;
            let uri = dir.to_str().ok_or_else(|| CoreError::Validation {
                field: "path".to_owned(),
                reason: "lancedb path must be valid UTF-8".to_owned(),
            })?;
            let db = connect(uri)
                .execute()
                .await
                .map_err(|e| storage_err("connect lancedb", e))?;
            Ok(Self { db, dim })
        }

        pub async fn upsert_embeddings(
            &self,
            table_name: &str,
            records: &[(String, String, Vec<f32>)],
        ) -> Result<usize, CoreError> {
            require_non_blank("table_name", table_name)?;
            if records.is_empty() {
                return Ok(0);
            }

            let dim_i32 = i32::try_from(self.dim).map_err(|_| CoreError::Validation {
                field: "dim".to_owned(),
                reason: "embedding dimension overflows i32".to_owned(),
            })?;

            let mut ids = Vec::with_capacity(records.len());
            let mut scopes = Vec::with_capacity(records.len());
            let mut vectors = Vec::with_capacity(records.len());
            for (event_id, scope, vec) in records {
                require_non_blank("event_id", event_id)?;
                require_non_blank("tenant_scope", scope)?;
                if vec.len() != self.dim || vec.iter().any(|x| !x.is_finite()) {
                    return Err(CoreError::Validation {
                        field: "embedding".to_owned(),
                        reason: format!(
                            "embedding must have finite length {} (got {})",
                            self.dim,
                            vec.len()
                        ),
                    });
                }
                ids.push(event_id.as_str());
                scopes.push(scope.as_str());
                vectors.push(Some(vec.iter().copied().map(Some).collect::<Vec<_>>()));
            }

            let schema = Arc::new(Schema::new(vec![
                Field::new("event_id", DataType::Utf8, false),
                Field::new("tenant_scope", DataType::Utf8, false),
                Field::new(
                    "vector",
                    DataType::FixedSizeList(
                        Arc::new(Field::new("item", DataType::Float32, true)),
                        dim_i32,
                    ),
                    false,
                ),
            ]));
            let batch = RecordBatch::try_new(
                schema,
                vec![
                    Arc::new(StringArray::from(ids)),
                    Arc::new(StringArray::from(scopes)),
                    Arc::new(
                        FixedSizeListArray::from_iter_primitive::<Float32Type, _, _>(
                            vectors, dim_i32,
                        ),
                    ),
                ],
            )
            .map_err(|e| storage_err("build lancedb RecordBatch", e))?;

            let existing = self
                .db
                .table_names()
                .execute()
                .await
                .map_err(|e| storage_err("list lancedb tables", e))?;
            if existing.iter().any(|name| name == table_name) {
                let table = self
                    .db
                    .open_table(table_name)
                    .execute()
                    .await
                    .map_err(|e| storage_err("open lancedb table", e))?;
                table
                    .add(batch)
                    .execute()
                    .await
                    .map_err(|e| storage_err("add lancedb rows", e))?;
            } else {
                self.db
                    .create_table(table_name, batch)
                    .execute()
                    .await
                    .map_err(|e| storage_err("create lancedb table", e))?;
            }

            Ok(records.len())
        }

        pub async fn search_nearest(
            &self,
            table_name: &str,
            query: &[f32],
            limit: usize,
        ) -> Result<Vec<VectorSearchHit>, CoreError> {
            require_non_blank("table_name", table_name)?;
            if query.len() != self.dim || query.iter().any(|x| !x.is_finite()) {
                return Err(CoreError::Validation {
                    field: "query".to_owned(),
                    reason: format!("query must have finite length {}", self.dim),
                });
            }
            if limit == 0 {
                return Ok(Vec::new());
            }

            let table = self
                .db
                .open_table(table_name)
                .execute()
                .await
                .map_err(|e| storage_err("open lancedb table", e))?;
            let stream = table
                .query()
                .limit(limit)
                .nearest_to(query)
                .map_err(|e| storage_err("build lancedb vector query", e))?
                .execute()
                .await
                .map_err(|e| storage_err("execute lancedb vector query", e))?;

            let batches =
                lancedb::datafusion::physical_plan::common::collect(stream.into_df_stream())
                    .await
                    .map_err(|e| storage_err("collect lancedb vector results", e))?;

            let mut hits = Vec::new();
            for batch in batches {
                let ids = batch
                    .column_by_name("event_id")
                    .ok_or_else(|| storage_err("lancedb result", "missing `event_id` column"))?
                    .as_string::<i32>();
                let scopes = batch
                    .column_by_name("tenant_scope")
                    .ok_or_else(|| storage_err("lancedb result", "missing `tenant_scope` column"))?
                    .as_string::<i32>();
                let dists = batch
                    .column_by_name("_distance")
                    .ok_or_else(|| storage_err("lancedb result", "missing `_distance` column"))?
                    .as_primitive::<Float32Type>();

                for idx in 0..batch.num_rows() {
                    hits.push(VectorSearchHit {
                        event_id: ids.value(idx).to_owned(),
                        tenant_scope: scopes.value(idx).to_owned(),
                        distance: dists.value(idx),
                    });
                }
            }
            Ok(hits)
        }
    }
}

#[cfg(feature = "vector-lancedb")]
pub use lance_store::{LanceVectorStore, VectorSearchHit};
