//! PostgreSQL [`ScanStore`] over fork migration `hm-0050-validation-scans`
//! (`hfs_validation_scans`, `hfs_validation_scan_failures`; the SQL lives in
//! `helios-persistence`'s fork migration track, nothing is created here).
//!
//! Every instance reads the same rows, so a scan started on one instance is
//! worked, paused and read from any other; a checkpoint is one transaction
//! (cursor, counters and the page's failing resources together), fenced by
//! the worker's `cluster_jobs` lease (`cluster_job_id`, `fencing_token`).

use async_trait::async_trait;
use deadpool_postgres::Pool;
use serde::de::DeserializeOwned;
use tokio_postgres::Row;
use tokio_postgres::error::SqlState;

use crate::model::{
    FailingResource, FailureFilter, FailurePage, ScanCounters, ScanCursor, ScanIssue, ScanRecord,
    ScanRequest, ScanState,
};
use crate::store::{CheckpointAck, ScanStore, ScanStoreError};

const COLUMNS: &str = "id, endpoint_id, endpoint_name, tenant_id, state, requested, spec, limits, \
                       settings, cursor, counters, error, cluster_job_id, fencing_token, \
                       created_by, created_at, started_at, updated_at, finished_at";

/// The PostgreSQL scan store.
#[derive(Clone)]
pub struct PgScanStore {
    pool: Pool,
}

impl std::fmt::Debug for PgScanStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgScanStore").finish_non_exhaustive()
    }
}

impl PgScanStore {
    /// Over the server's shared pool.
    pub fn new(pool: Pool) -> Self {
        Self { pool }
    }

    async fn client(&self) -> Result<deadpool_postgres::Object, ScanStoreError> {
        self.pool
            .get()
            .await
            .map_err(|e| ScanStoreError::Unavailable(e.to_string()))
    }
}

fn db(e: tokio_postgres::Error) -> ScanStoreError {
    ScanStoreError::Unavailable(e.to_string())
}

fn json<T: DeserializeOwned + Default>(row: &Row, col: &str) -> T {
    row.try_get::<_, serde_json::Value>(col)
        .ok()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default()
}

fn to_json<T: serde::Serialize>(v: &T) -> serde_json::Value {
    serde_json::to_value(v).unwrap_or(serde_json::Value::Null)
}

fn record(row: &Row) -> Result<ScanRecord, ScanStoreError> {
    let state: String = row.get("state");
    let limits: serde_json::Value = row.get("limits");
    Ok(ScanRecord {
        id: row.get("id"),
        endpoint_id: row.get("endpoint_id"),
        endpoint_name: row.get("endpoint_name"),
        tenant_id: row.get("tenant_id"),
        state: ScanState::parse(&state)
            .ok_or_else(|| ScanStoreError::Unavailable(format!("bad scan state {state}")))?,
        requested: row
            .get::<_, Option<String>>("requested")
            .as_deref()
            .and_then(ScanRequest::parse),
        spec: json(row, "spec"),
        limits: serde_json::from_value(limits)
            .map_err(|e| ScanStoreError::Unavailable(format!("bad scan limits: {e}")))?,
        settings: row.get("settings"),
        cursor: json::<ScanCursor>(row, "cursor"),
        counters: json::<ScanCounters>(row, "counters"),
        error: row.get("error"),
        cluster_job_id: row.get("cluster_job_id"),
        fencing_token: row.get("fencing_token"),
        created_by: row.get("created_by"),
        created_at: row.get("created_at"),
        started_at: row.get("started_at"),
        updated_at: row.get("updated_at"),
        finished_at: row.get("finished_at"),
    })
}

fn failure(row: &Row) -> FailingResource {
    FailingResource {
        resource_type: row.get("resource_type"),
        resource_id: row.get("resource_id"),
        version_id: row.get("version_id"),
        error_count: row.get::<_, i32>("error_count").max(0) as u32,
        warning_count: row.get::<_, i32>("warning_count").max(0) as u32,
        codes: row.get("codes"),
        issues: json::<Vec<ScanIssue>>(row, "issues"),
    }
}

const STATES_ACTIVE: &str = "('queued','running','paused')";

#[async_trait]
impl ScanStore for PgScanStore {
    async fn insert(&self, s: &ScanRecord) -> Result<(), ScanStoreError> {
        let c = self.client().await?;
        let r = c
            .execute(
                "INSERT INTO hfs_validation_scans
                    (id, endpoint_id, endpoint_name, tenant_id, state, spec, limits, settings,
                     cursor, counters, created_by, created_at, updated_at)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$12)",
                &[
                    &s.id,
                    &s.endpoint_id,
                    &s.endpoint_name,
                    &s.tenant_id,
                    &s.state.as_str(),
                    &to_json(&s.spec),
                    &to_json(&s.limits),
                    &s.settings,
                    &to_json(&s.cursor),
                    &to_json(&s.counters),
                    &s.created_by,
                    &s.created_at,
                ],
            )
            .await;
        match r {
            Ok(_) => Ok(()),
            Err(e) if e.code() == Some(&SqlState::UNIQUE_VIOLATION) => {
                let active: Option<String> = c
                    .query_opt(
                        &format!(
                            "SELECT id FROM hfs_validation_scans
                              WHERE endpoint_id = $1 AND state IN {STATES_ACTIVE}"
                        ),
                        &[&s.endpoint_id],
                    )
                    .await
                    .map_err(db)?
                    .map(|r| r.get(0));
                Err(ScanStoreError::Active(active.unwrap_or_default()))
            }
            Err(e) => Err(db(e)),
        }
    }

    async fn get(&self, id: &str) -> Result<Option<ScanRecord>, ScanStoreError> {
        let c = self.client().await?;
        c.query_opt(
            &format!("SELECT {COLUMNS} FROM hfs_validation_scans WHERE id = $1"),
            &[&id],
        )
        .await
        .map_err(db)?
        .map(|r| record(&r))
        .transpose()
    }

    async fn list(
        &self,
        endpoint_id: &str,
        limit: usize,
    ) -> Result<Vec<ScanRecord>, ScanStoreError> {
        let c = self.client().await?;
        let limit = limit.min(10_000) as i64;
        c.query(
            &format!(
                "SELECT {COLUMNS} FROM hfs_validation_scans WHERE endpoint_id = $1
                  ORDER BY created_at DESC, id DESC LIMIT $2"
            ),
            &[&endpoint_id, &limit],
        )
        .await
        .map_err(db)?
        .iter()
        .map(record)
        .collect()
    }

    async fn live(&self) -> Result<Vec<ScanRecord>, ScanStoreError> {
        let c = self.client().await?;
        c.query(
            &format!(
                "SELECT {COLUMNS} FROM hfs_validation_scans
                  WHERE state IN ('queued','running') ORDER BY created_at"
            ),
            &[],
        )
        .await
        .map_err(db)?
        .iter()
        .map(record)
        .collect()
    }

    async fn attach_job(&self, id: &str, cluster_job_id: &str) -> Result<(), ScanStoreError> {
        let c = self.client().await?;
        let n = c
            .execute(
                "UPDATE hfs_validation_scans
                    SET cluster_job_id = $2, fencing_token = 0, updated_at = NOW()
                  WHERE id = $1 AND state = 'queued'",
                &[&id, &cluster_job_id],
            )
            .await
            .map_err(db)?;
        if n == 1 {
            return Ok(());
        }
        match self.get(id).await? {
            None => Err(ScanStoreError::NotFound),
            Some(s) => Err(ScanStoreError::WrongState(s.state)),
        }
    }

    async fn transition(
        &self,
        id: &str,
        from: &[ScanState],
        to: ScanState,
    ) -> Result<ScanRecord, ScanStoreError> {
        let c = self.client().await?;
        let from: Vec<&str> = from.iter().map(|s| s.as_str()).collect();
        let row = c
            .query_opt(
                &format!(
                    "UPDATE hfs_validation_scans
                        SET state = $3, requested = NULL, updated_at = NOW(),
                            finished_at = CASE WHEN $4 THEN NOW() ELSE finished_at END
                      WHERE id = $1 AND state = ANY($2)
                  RETURNING {COLUMNS}"
                ),
                &[&id, &from, &to.as_str(), &to.is_terminal()],
            )
            .await
            .map_err(db)?;
        match row {
            Some(r) => record(&r),
            None => match self.get(id).await? {
                None => Err(ScanStoreError::NotFound),
                Some(s) => Err(ScanStoreError::WrongState(s.state)),
            },
        }
    }

    async fn request(&self, id: &str, request: ScanRequest) -> Result<ScanRecord, ScanStoreError> {
        let c = self.client().await?;
        let row = c
            .query_opt(
                &format!(
                    "UPDATE hfs_validation_scans
                        SET requested = CASE WHEN requested = 'cancel' THEN 'cancel' ELSE $2 END,
                            updated_at = NOW()
                      WHERE id = $1 AND state = 'running'
                  RETURNING {COLUMNS}"
                ),
                &[&id, &request.as_str()],
            )
            .await
            .map_err(db)?;
        match row {
            Some(r) => record(&r),
            None => match self.get(id).await? {
                None => Err(ScanStoreError::NotFound),
                Some(s) => Err(ScanStoreError::WrongState(s.state)),
            },
        }
    }

    async fn begin(
        &self,
        id: &str,
        cluster_job_id: &str,
        token: i64,
    ) -> Result<ScanRecord, ScanStoreError> {
        let c = self.client().await?;
        let row = c
            .query_opt(
                &format!(
                    "UPDATE hfs_validation_scans
                        SET state = 'running', fencing_token = $3,
                            started_at = COALESCE(started_at, NOW()), updated_at = NOW()
                      WHERE id = $1 AND cluster_job_id = $2
                        AND state IN ('queued','running') AND fencing_token < $3
                  RETURNING {COLUMNS}"
                ),
                &[&id, &cluster_job_id, &token],
            )
            .await
            .map_err(db)?;
        match row {
            Some(r) => record(&r),
            None => match self.get(id).await? {
                None => Err(ScanStoreError::NotFound),
                Some(_) => Err(ScanStoreError::LeaseLost),
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn checkpoint(
        &self,
        id: &str,
        cluster_job_id: &str,
        token: i64,
        cursor: &ScanCursor,
        counters: &ScanCounters,
        failures: &[FailingResource],
        max_failures: u32,
    ) -> Result<CheckpointAck, ScanStoreError> {
        let mut c = self.client().await?;
        let tx = c.transaction().await.map_err(db)?;
        let Some(row) = tx
            .query_opt(
                "SELECT counters FROM hfs_validation_scans
                  WHERE id = $1 AND cluster_job_id = $2 AND fencing_token = $3
                    AND state = 'running'
                  FOR UPDATE",
                &[&id, &cluster_job_id, &token],
            )
            .await
            .map_err(db)?
        else {
            return Err(ScanStoreError::LeaseLost);
        };
        let stored: ScanCounters = json(&row, "counters");
        let mut rows: i64 = tx
            .query_one(
                "SELECT COUNT(*) FROM hfs_validation_scan_failures WHERE scan_id = $1",
                &[&id],
            )
            .await
            .map_err(db)?
            .get(0);
        let mut dropped = 0u64;
        let insert = tx
            .prepare(
                "INSERT INTO hfs_validation_scan_failures
                    (scan_id, resource_type, resource_id, version_id, error_count,
                     warning_count, codes, issues)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
                 ON CONFLICT (scan_id, resource_type, resource_id) DO UPDATE
                    SET version_id = EXCLUDED.version_id, error_count = EXCLUDED.error_count,
                        warning_count = EXCLUDED.warning_count, codes = EXCLUDED.codes,
                        issues = EXCLUDED.issues
                 RETURNING (xmax = 0) AS inserted",
            )
            .await
            .map_err(db)?;
        let update = tx
            .prepare(
                "UPDATE hfs_validation_scan_failures
                    SET version_id = $4, error_count = $5, warning_count = $6, codes = $7,
                        issues = $8
                  WHERE scan_id = $1 AND resource_type = $2 AND resource_id = $3",
            )
            .await
            .map_err(db)?;
        for f in failures {
            let (errors, warnings) = (f.error_count as i32, f.warning_count as i32);
            let issues = to_json(&f.issues);
            let params: [&(dyn tokio_postgres::types::ToSql + Sync); 8] = [
                &id,
                &f.resource_type,
                &f.resource_id,
                &f.version_id,
                &errors,
                &warnings,
                &f.codes,
                &issues,
            ];
            if rows < i64::from(max_failures) {
                let inserted: bool = tx.query_one(&insert, &params).await.map_err(db)?.get(0);
                if inserted {
                    rows += 1;
                }
            } else if tx.execute(&update, &params).await.map_err(db)? == 0 {
                dropped += 1;
            }
        }
        let mut counters = counters.clone();
        counters.failures_recorded = rows as u64;
        counters.failures_dropped = stored.failures_dropped + dropped;
        let requested: Option<String> = tx
            .query_one(
                "UPDATE hfs_validation_scans
                    SET cursor = $2, counters = $3, updated_at = NOW()
                  WHERE id = $1
              RETURNING requested",
                &[&id, &to_json(cursor), &to_json(&counters)],
            )
            .await
            .map_err(db)?
            .get(0);
        tx.commit().await.map_err(db)?;
        Ok(CheckpointAck {
            requested: requested.as_deref().and_then(ScanRequest::parse),
        })
    }

    async fn finish(
        &self,
        id: &str,
        cluster_job_id: &str,
        token: i64,
        state: ScanState,
        error: Option<&str>,
    ) -> Result<(), ScanStoreError> {
        let c = self.client().await?;
        let n = c
            .execute(
                "UPDATE hfs_validation_scans
                    SET state = $4, requested = NULL, error = $5, updated_at = NOW(),
                        finished_at = CASE WHEN $6 THEN NOW() ELSE finished_at END
                  WHERE id = $1 AND cluster_job_id = $2 AND fencing_token = $3
                    AND state = 'running'",
                &[
                    &id,
                    &cluster_job_id,
                    &token,
                    &state.as_str(),
                    &error,
                    &state.is_terminal(),
                ],
            )
            .await
            .map_err(db)?;
        if n == 1 {
            Ok(())
        } else {
            Err(ScanStoreError::LeaseLost)
        }
    }

    async fn failures(
        &self,
        id: &str,
        filter: &FailureFilter,
        offset: u64,
        limit: u64,
    ) -> Result<FailurePage, ScanStoreError> {
        let c = self.client().await?;
        let where_ = "scan_id = $1
                      AND ($2::text IS NULL OR resource_type = $2)
                      AND ($3::text IS NULL OR $3 = ANY(codes))";
        let total: i64 = c
            .query_one(
                &format!("SELECT COUNT(*) FROM hfs_validation_scan_failures WHERE {where_}"),
                &[&id, &filter.resource_type, &filter.code],
            )
            .await
            .map_err(db)?
            .get(0);
        let (offset, limit) = (offset.min(i64::MAX as u64) as i64, limit.min(10_000) as i64);
        let rows = c
            .query(
                &format!(
                    "SELECT resource_type, resource_id, version_id, error_count, warning_count,
                            codes, issues
                       FROM hfs_validation_scan_failures WHERE {where_}
                      ORDER BY resource_type COLLATE \"C\", resource_id COLLATE \"C\"
                      OFFSET $4 LIMIT $5"
                ),
                &[&id, &filter.resource_type, &filter.code, &offset, &limit],
            )
            .await
            .map_err(db)?;
        Ok(FailurePage {
            total: total as u64,
            items: rows.iter().map(failure).collect(),
        })
    }

    async fn prune(&self, endpoint_id: &str, keep: usize) -> Result<u64, ScanStoreError> {
        let c = self.client().await?;
        let keep = keep as i64;
        c.execute(
            "DELETE FROM hfs_validation_scans
              WHERE id IN (
                SELECT id FROM (
                  SELECT id, state,
                         ROW_NUMBER() OVER (ORDER BY created_at DESC, id DESC) AS n
                    FROM hfs_validation_scans WHERE endpoint_id = $1) ranked
                 WHERE n > $2 AND state IN ('completed','failed','cancelled'))",
            &[&endpoint_id, &keep],
        )
        .await
        .map_err(db)
    }
}
