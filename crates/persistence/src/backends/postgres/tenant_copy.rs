//! Set-based copy of one tenant's data into another tenant, inside
//! PostgreSQL (FHIR server manager P6: the `storage-copy` initial load and
//! endpoint duplication, design §9.2 / D-15).
//!
//! One transaction copies, with `tenant_id` rewritten:
//!
//! * `resources` (current versions, deleted tombstones included),
//! * `resource_history` (every version, or only the rows of the current
//!   versions so `vread` / `_history` of the copy are consistent),
//! * `search_index` and `resource_fts` (so search works on the copy without
//!   a reindex),
//! * optionally the IG package registry (`hfs_packages`,
//!   `hfs_package_resources`),
//! * the `tenants` registry row.
//!
//! Column lists are read from `information_schema` at run time, so columns
//! added by later migrations are carried along without touching this file.
//! The SearchParameter epoch of the target tenant is bumped by the existing
//! row trigger on `resources`; the in-process SearchParameter cache is
//! reloaded after the commit.
//!
//! ## Progress (provisioning progress bar)
//!
//! [`PostgresBackend::copy_tenant_observed`] reports what it does to an
//! observer: first a [`TenantCopyPlan`] (exact per-type resource counts,
//! exact history row count, an estimate of the search-index rows from the
//! planner statistics), then one event per chunk. To have something to
//! report *inside* the one transaction, each per-resource table is copied
//! per resource type in id ranges (`id > lo AND id <= hi`, boundaries every
//! N resources of that type, taken from `resources`), followed by one
//! statement per type found in the table but not in `resources` (history
//! of expunged types, orphan index rows). The ranges of a type cover the
//! whole id space, so exactly the same rows are inserted as by the former
//! single statement per table; it is still one transaction, and the
//! observer can stop it between chunks (the transaction rolls back).
use std::collections::BTreeMap;

use crate::error::{BackendError, StorageError, StorageResult};

use super::PostgresBackend;

/// What to copy.
#[derive(Debug, Clone, Default)]
pub struct TenantCopyOptions {
    /// Copy every history version (otherwise only current versions).
    pub include_history: bool,
    /// Only these resource types (`None` = all).
    pub resource_types: Option<Vec<String>>,
    /// Copy the IG package registry rows.
    pub copy_packages: bool,
    /// Refuse when the target tenant already holds resources.
    pub require_empty_target: bool,
    /// Resources per chunk (`None`: `count / 25`, clamped to 2,000..=20,000).
    pub chunk_size: Option<u64>,
}

/// Rows copied per table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TenantCopyReport {
    /// Table name → rows inserted.
    pub rows: BTreeMap<String, u64>,
}

impl TenantCopyReport {
    /// Rows copied into `resources`.
    pub fn resources(&self) -> u64 {
        self.rows.get("resources").copied().unwrap_or(0)
    }
}

/// The steps of a copy, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TenantCopyStep {
    /// `resources`.
    Resources,
    /// `resource_history`.
    History,
    /// `search_index`.
    SearchIndex,
    /// `resource_fts`.
    FullText,
    /// `hfs_packages` + `hfs_package_resources`.
    Packages,
}

impl TenantCopyStep {
    fn of_table(table: &str) -> Self {
        match table {
            "resources" => Self::Resources,
            "resource_history" => Self::History,
            "search_index" => Self::SearchIndex,
            "resource_fts" => Self::FullText,
            _ => Self::Packages,
        }
    }
}

/// What a copy is about to do (counted inside the copy's transaction).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TenantCopyPlan {
    /// Resources per type (exact, tombstones included), sorted by type.
    pub resources_by_type: Vec<(String, u64)>,
    /// `resource_history` rows to copy (exact).
    pub history_rows: u64,
    /// `search_index` rows to copy — an **estimate** from the planner
    /// statistics (an exact count would read every index row twice).
    pub search_index_rows: u64,
    /// IG package registry rows (exact; 0 when not copied).
    pub package_rows: u64,
    /// Which steps run (absent tables and options leave some out).
    pub steps: Vec<TenantCopyStep>,
}

impl TenantCopyPlan {
    /// Resources in total.
    pub fn resources(&self) -> u64 {
        self.resources_by_type.iter().map(|(_, n)| n).sum()
    }
}

/// What the copy reports to its observer.
#[derive(Debug, Clone, Copy)]
pub enum TenantCopyEvent<'a> {
    /// Counted, nothing copied yet.
    Planned(&'a TenantCopyPlan),
    /// A step begins.
    StepStarted(TenantCopyStep),
    /// One chunk of `resource_type` was copied: `done` resources of that
    /// type are now through this step; `rows` table rows the chunk inserted.
    Chunk {
        /// Step.
        step: TenantCopyStep,
        /// Type.
        resource_type: &'a str,
        /// Resources of this type through this step so far.
        done: u64,
        /// Rows inserted by this chunk.
        rows: u64,
    },
    /// A step finished with `rows` rows inserted.
    StepFinished {
        /// Step.
        step: TenantCopyStep,
        /// Rows.
        rows: u64,
    },
    /// Every row is in: commit and the SearchParameter cache reload follow
    /// (the copy returns once both are done).
    Finalizing,
}

fn err(message: String) -> StorageError {
    StorageError::Backend(BackendError::Internal {
        backend_name: "postgres".to_string(),
        message,
        source: None,
    })
}

/// Quotes an identifier read from the catalog.
fn ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Resources per chunk for a type of `count` resources.
fn chunk_size(count: u64, fixed: Option<u64>) -> u64 {
    match fixed {
        Some(n) => n.max(1),
        None => (count / 25).clamp(2_000, 20_000),
    }
}

/// The id column of a per-resource table (`None`: copied in one statement).
fn id_column(table: &str) -> Option<&'static str> {
    match table {
        "resources" | "resource_history" => Some("id"),
        "search_index" | "resource_fts" => Some("resource_id"),
        _ => None,
    }
}

/// `(lo, hi]` id ranges covering everything given ascending boundaries.
fn ranges(bounds: &[String]) -> Vec<(Option<&str>, Option<&str>)> {
    let mut out = Vec::with_capacity(bounds.len() + 1);
    let mut lo: Option<&str> = None;
    for b in bounds {
        out.push((lo, Some(b.as_str())));
        lo = Some(b.as_str());
    }
    out.push((lo, None));
    out
}

/// Message of the error a stopped copy returns.
pub const COPY_STOPPED: &str = "tenant copy stopped";

type Observer<'o> = &'o (dyn Fn(TenantCopyEvent<'_>) -> bool + Send + Sync);

impl PostgresBackend {
    /// Copies tenant `source` into tenant `target` (see the module docs).
    pub async fn copy_tenant(
        &self,
        source: &str,
        target: &str,
        options: &TenantCopyOptions,
    ) -> StorageResult<TenantCopyReport> {
        self.copy_tenant_observed(source, target, options, &|_| true)
            .await
    }

    /// [`copy_tenant`](Self::copy_tenant) reporting its plan and every chunk
    /// to `observe`; when `observe` returns `false` the copy stops and its
    /// transaction rolls back (error [`COPY_STOPPED`]).
    pub async fn copy_tenant_observed(
        &self,
        source: &str,
        target: &str,
        options: &TenantCopyOptions,
        observe: Observer<'_>,
    ) -> StorageResult<TenantCopyReport> {
        if source == target {
            return Err(err("source and target tenant are the same".into()));
        }
        let mut client = self
            .pool()
            .get()
            .await
            .map_err(|e| err(format!("tenant copy: no connection: {e}")))?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| err(format!("tenant copy: begin: {e}")))?;
        // A copy of a large tenant legitimately runs longer than the request
        // statement timeout the pool sets.
        tx.batch_execute("SET LOCAL statement_timeout = 0")
            .await
            .map_err(|e| err(format!("tenant copy: {e}")))?;

        if options.require_empty_target {
            let busy: bool = tx
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM resources WHERE tenant_id = $1)",
                    &[&target],
                )
                .await
                .map_err(|e| err(format!("tenant copy: {e}")))?
                .get(0);
            if busy {
                return Err(err(format!(
                    "target tenant {target:?} already holds resources"
                )));
            }
        }

        let types: Option<Vec<String>> = options.resource_types.clone();
        let mut report = TenantCopyReport::default();
        let q = |e: tokio_postgres::Error| err(format!("tenant copy: {e}"));

        // (table, excluded columns, history-style filter, typed)
        let mut plan: Vec<(&str, &[&str], bool, bool)> = vec![
            ("resources", &[], false, true),
            ("resource_history", &[], !options.include_history, true),
            ("search_index", &["id"], false, true),
            ("resource_fts", &[], false, true),
        ];
        if options.copy_packages {
            plan.push(("hfs_packages", &[], false, false));
            plan.push(("hfs_package_resources", &[], false, true));
        }
        let mut present = Vec::with_capacity(plan.len());
        for p in plan {
            let exists: bool = tx
                .query_one(
                    "SELECT to_regclass(format('%I.%I', current_schema(), $1::text)) IS NOT NULL",
                    &[&p.0],
                )
                .await
                .map_err(q)?
                .get(0);
            if exists {
                present.push(p);
            }
        }
        let has = |t: &str| present.iter().any(|p| p.0 == t);

        // ---- Plan: counts (exact) and the index estimate.
        let by_type: Vec<(String, u64)> = tx
            .query(
                "SELECT resource_type, COUNT(*)::bigint FROM resources
                  WHERE tenant_id = $1 AND ($2::text[] IS NULL OR resource_type = ANY($2::text[]))
                  GROUP BY resource_type ORDER BY resource_type",
                &[&source, &types],
            )
            .await
            .map_err(q)?
            .iter()
            .map(|r| (r.get::<_, String>(0), r.get::<_, i64>(1).max(0) as u64))
            .collect();
        let total: u64 = by_type.iter().map(|(_, n)| n).sum();
        let history_rows = if !has("resource_history") {
            0
        } else if options.include_history {
            tx.query_one(
                "SELECT COUNT(*)::bigint FROM resource_history
                  WHERE tenant_id = $1 AND ($2::text[] IS NULL OR resource_type = ANY($2::text[]))",
                &[&source, &types],
            )
            .await
            .map_err(q)?
            .get::<_, i64>(0)
            .max(0) as u64
        } else {
            total
        };
        let search_index_rows = if has("search_index") {
            // reltuples(search_index) × this tenant's share of `resources`.
            let row = tx
                .query_one(
                    "SELECT COALESCE((SELECT reltuples FROM pg_class
                                       WHERE oid = to_regclass(format('%I.%I', current_schema(), 'search_index'))), -1)::float8,
                            COALESCE((SELECT reltuples FROM pg_class
                                       WHERE oid = to_regclass(format('%I.%I', current_schema(), 'resources'))), -1)::float8",
                    &[],
                )
                .await
                .map_err(q)?;
            let (si, res): (f64, f64) = (row.get(0), row.get(1));
            if si > 0.0 && res > 0.0 {
                ((si / res) * total as f64).round() as u64
            } else {
                total.saturating_mul(30)
            }
        } else {
            0
        };
        let package_rows = if has("hfs_package_resources") {
            tx.query_one(
                "SELECT COUNT(*)::bigint FROM hfs_package_resources WHERE tenant_id = $1",
                &[&source],
            )
            .await
            .map_err(q)?
            .get::<_, i64>(0)
            .max(0) as u64
        } else {
            0
        };
        let mut steps: Vec<TenantCopyStep> = Vec::new();
        for p in &present {
            let s = TenantCopyStep::of_table(p.0);
            if !steps.contains(&s) {
                steps.push(s);
            }
        }
        let copy_plan = TenantCopyPlan {
            resources_by_type: by_type.clone(),
            history_rows,
            search_index_rows,
            package_rows,
            steps,
        };
        if !observe(TenantCopyEvent::Planned(&copy_plan)) {
            return Err(err(COPY_STOPPED.into()));
        }

        // ---- Chunk boundaries per type (every N-th id of the type).
        let mut bounds: Vec<Vec<String>> = Vec::with_capacity(by_type.len());
        for (rt, n) in &by_type {
            let size = chunk_size(*n, options.chunk_size);
            if *n <= size {
                bounds.push(Vec::new());
                continue;
            }
            let b: Vec<String> = tx
                .query(
                    "SELECT id FROM (
                        SELECT id, row_number() OVER (ORDER BY id) AS rn FROM resources
                         WHERE tenant_id = $1 AND resource_type = $2) t
                      WHERE rn % $3 = 0 AND rn < $4 ORDER BY id",
                    &[&source, rt, &(size as i64), &(*n as i64)],
                )
                .await
                .map_err(q)?
                .iter()
                .map(|r| r.get::<_, String>(0))
                .collect();
            bounds.push(b);
        }
        let iterated: Vec<String> = by_type.iter().map(|(t, _)| t.clone()).collect();

        let mut last_step: Option<TenantCopyStep> = None;
        let mut step_rows: u64 = 0;
        for (table, excluded, history_filter, typed) in present {
            let step = TenantCopyStep::of_table(table);
            if last_step != Some(step) {
                if let Some(prev) = last_step
                    && !observe(TenantCopyEvent::StepFinished {
                        step: prev,
                        rows: step_rows,
                    })
                {
                    return Err(err(COPY_STOPPED.into()));
                }
                step_rows = 0;
                last_step = Some(step);
                if !observe(TenantCopyEvent::StepStarted(step)) {
                    return Err(err(COPY_STOPPED.into()));
                }
            }
            let columns: Vec<String> = tx
                .query(
                    "SELECT column_name::text FROM information_schema.columns
                      WHERE table_schema = current_schema() AND table_name = $1
                        AND is_generated = 'NEVER'
                      ORDER BY ordinal_position",
                    &[&table],
                )
                .await
                .map_err(|e| err(format!("tenant copy: columns of {table}: {e}")))?
                .iter()
                .map(|r| r.get::<_, String>(0))
                .filter(|c| !excluded.contains(&c.as_str()))
                .collect();
            if !columns.iter().any(|c| c == "tenant_id") {
                continue;
            }
            let insert_cols = columns
                .iter()
                .map(|c| ident(c))
                .collect::<Vec<_>>()
                .join(", ");
            let select_cols = columns
                .iter()
                .map(|c| {
                    if c == "tenant_id" {
                        "$2::text".to_string()
                    } else {
                        format!("s.{}", ident(c))
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            let head = format!(
                "INSERT INTO {t} ({insert_cols}) SELECT {select_cols} FROM {t} s WHERE s.tenant_id = $1",
                t = ident(table)
            );
            // Only the rows of current versions (same rows as the former
            // `(type, id, version) IN (SELECT … FROM resources …)`).
            let extra = if history_filter {
                " AND EXISTS (SELECT 1 FROM resources r WHERE r.tenant_id = $1 \
                 AND r.resource_type = s.resource_type AND r.id = s.id AND r.version_id = s.version_id)"
            } else {
                ""
            };
            let typed_col = typed && columns.iter().any(|c| c == "resource_type");
            let mut table_rows: u64 = 0;
            match id_column(table).filter(|_| typed_col) {
                Some(idc) => {
                    let idc = ident(idc);
                    // Types present in `resources`, in id ranges.
                    for ((rt, n), b) in by_type.iter().zip(&bounds) {
                        let size = chunk_size(*n, options.chunk_size);
                        let mut done: u64 = 0;
                        for (lo, hi) in ranges(b) {
                            let mut sql = format!("{head} AND s.resource_type = $3");
                            let mut params: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
                                vec![&source, &target, rt];
                            if let Some(lo) = &lo {
                                params.push(lo);
                                sql.push_str(&format!(" AND s.{idc} > ${}", params.len()));
                            }
                            if let Some(hi) = &hi {
                                params.push(hi);
                                sql.push_str(&format!(" AND s.{idc} <= ${}", params.len()));
                            }
                            sql.push_str(extra);
                            sql.push_str(" ON CONFLICT DO NOTHING");
                            let rows = tx
                                .execute(&sql, &params)
                                .await
                                .map_err(|e| err(format!("tenant copy: {table}: {e}")))?;
                            table_rows += rows;
                            done = if hi.is_some() {
                                (done + size).min(*n)
                            } else {
                                *n
                            };
                            if !observe(TenantCopyEvent::Chunk {
                                step,
                                resource_type: rt,
                                done,
                                rows,
                            }) {
                                return Err(err(COPY_STOPPED.into()));
                            }
                        }
                    }
                    // Types only this table has (loose index scan over the
                    // `(tenant_id, resource_type, …)` index every one of
                    // these tables carries).
                    let others: Vec<String> = tx
                        .query(
                            &format!(
                                "WITH RECURSIVE t AS (
                                   (SELECT resource_type FROM {t} WHERE tenant_id = $1 ORDER BY resource_type LIMIT 1)
                                   UNION ALL
                                   SELECT (SELECT resource_type FROM {t} WHERE tenant_id = $1
                                            AND resource_type > t.resource_type ORDER BY resource_type LIMIT 1)
                                     FROM t WHERE t.resource_type IS NOT NULL)
                                 SELECT resource_type FROM t WHERE resource_type IS NOT NULL",
                                t = ident(table)
                            ),
                            &[&source],
                        )
                        .await
                        .map_err(|e| err(format!("tenant copy: types of {table}: {e}")))?
                        .iter()
                        .map(|r| r.get::<_, String>(0))
                        .filter(|t| !iterated.contains(t))
                        .filter(|t| types.as_ref().is_none_or(|ts| ts.contains(t)))
                        .collect();
                    for rt in &others {
                        let sql = format!(
                            "{head} AND s.resource_type = $3{extra} ON CONFLICT DO NOTHING"
                        );
                        table_rows += tx
                            .execute(&sql, &[&source, &target, rt])
                            .await
                            .map_err(|e| err(format!("tenant copy: {table}: {e}")))?;
                    }
                }
                None => {
                    let type_filter = if typed_col {
                        " AND ($3::text[] IS NULL OR s.resource_type = ANY($3::text[]))"
                    } else {
                        " AND $3::text[] IS NOT DISTINCT FROM $3::text[]"
                    };
                    let sql = format!("{head}{type_filter}{extra} ON CONFLICT DO NOTHING");
                    table_rows += tx
                        .execute(&sql, &[&source, &target, &types])
                        .await
                        .map_err(|e| err(format!("tenant copy: {table}: {e}")))?;
                }
            }
            step_rows += table_rows;
            report.rows.insert(table.to_string(), table_rows);
        }
        if let Some(prev) = last_step
            && !observe(TenantCopyEvent::StepFinished {
                step: prev,
                rows: step_rows,
            })
        {
            return Err(err(COPY_STOPPED.into()));
        }

        if !observe(TenantCopyEvent::Finalizing) {
            return Err(err(COPY_STOPPED.into()));
        }
        let finalizing = std::time::Instant::now();
        // hm-0040: the copied index rows have not been checked against the
        // target's resources, so the target's "verified" markers go; its
        // counts use the resources join until the next verification.
        let markers: bool = tx
            .query_one(
                "SELECT to_regclass(format('%I.%I', current_schema(), 'hfs_search_index_liveness')) IS NOT NULL",
                &[],
            )
            .await
            .map_err(|e| err(format!("tenant copy: {e}")))?
            .get(0);
        if markers {
            tx.execute(
                "DELETE FROM hfs_search_index_liveness WHERE tenant_id = $1",
                &[&target],
            )
            .await
            .map_err(|e| err(format!("tenant copy: liveness markers: {e}")))?;
        }

        // The tenant registry row (display name carried over when present).
        let registered = tx
            .query_one(
                "SELECT to_regclass(format('%I.%I', current_schema(), 'tenants')) IS NOT NULL",
                &[],
            )
            .await
            .map_err(|e| err(format!("tenant copy: {e}")))?
            .get::<_, bool>(0);
        if registered {
            tx.execute(
                "INSERT INTO tenants (id) VALUES ($1) ON CONFLICT (id) DO NOTHING",
                &[&target],
            )
            .await
            .map_err(|e| err(format!("tenant copy: register tenant: {e}")))?;
        }

        tx.commit()
            .await
            .map_err(|e| err(format!("tenant copy: commit: {e}")))?;
        let committed_ms = finalizing.elapsed().as_millis() as u64;
        drop(client);
        self.forget_search_index_liveness(target);
        let reload = std::time::Instant::now();
        if let Err(e) = self.reload_stored_cache().await {
            tracing::warn!("SearchParameter cache reload after tenant copy failed: {e}");
        }
        tracing::info!(
            source,
            target,
            rows = ?report.rows,
            commit_ms = committed_ms,
            cache_reload_ms = reload.elapsed().as_millis() as u64,
            "tenant copied"
        );
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_are_quoted() {
        assert_eq!(ident("tenant_id"), "\"tenant_id\"");
        assert_eq!(ident("we\"ird"), "\"we\"\"ird\"");
    }

    #[test]
    fn chunks_cover_the_id_space() {
        assert_eq!(ranges(&[]), vec![(None, None)]);
        let b = vec!["b".to_string(), "d".to_string()];
        assert_eq!(
            ranges(&b),
            vec![(None, Some("b")), (Some("b"), Some("d")), (Some("d"), None)]
        );
        assert_eq!(chunk_size(10, None), 2_000);
        assert_eq!(chunk_size(100_000, None), 4_000);
        assert_eq!(chunk_size(10_000_000, None), 20_000);
        assert_eq!(chunk_size(10, Some(3)), 3);
        assert_eq!(chunk_size(10, Some(0)), 1);
        assert_eq!(id_column("search_index"), Some("resource_id"));
        assert_eq!(id_column("hfs_packages"), None);
    }

    #[test]
    fn report_counts_resources() {
        let mut r = TenantCopyReport::default();
        assert_eq!(r.resources(), 0);
        r.rows.insert("resources".into(), 7);
        assert_eq!(r.resources(), 7);
    }
}
