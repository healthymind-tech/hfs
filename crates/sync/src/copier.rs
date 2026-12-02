//! Set-based tenant copy (the `storage-copy` initial load, endpoint
//! duplication with data). Implemented for PostgreSQL by
//! `PostgresBackend::copy_tenant_observed` (persistence `tenant_copy.rs`).

use async_trait::async_trait;

/// What to copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyRequest {
    /// From.
    pub source_tenant: String,
    /// Into (must hold no resources).
    pub target_tenant: String,
    /// Every history version, not only current ones.
    pub include_history: bool,
    /// Only these types.
    pub resource_types: Option<Vec<String>>,
    /// Package registry rows too.
    pub copy_packages: bool,
}

/// What was copied.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CopyReport {
    /// Resources (current versions) copied.
    pub resources: u64,
    /// Rows per table, for the log.
    pub summary: String,
}

/// A step of the copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CopyStep {
    /// Current versions.
    Resources,
    /// History rows.
    History,
    /// Search index rows.
    SearchIndex,
    /// Full-text rows.
    FullText,
    /// Package registry rows.
    Packages,
}

/// What the copy counted before copying.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CopyPlan {
    /// Resources per type (exact).
    pub resources_by_type: Vec<(String, u64)>,
    /// History rows (exact).
    pub history_rows: u64,
    /// Search index rows (estimate).
    pub search_index_rows: u64,
    /// Package registry rows (exact).
    pub package_rows: u64,
    /// The steps that run.
    pub steps: Vec<CopyStep>,
}

/// Progress events of a copy.
#[derive(Debug, Clone, Copy)]
pub enum CopyEvent<'a> {
    /// Counted.
    Planned(&'a CopyPlan),
    /// A step begins.
    StepStarted(CopyStep),
    /// `done` resources of `resource_type` are through `step`.
    Chunk {
        /// Step.
        step: CopyStep,
        /// Type.
        resource_type: &'a str,
        /// Done (of that type, in that step).
        done: u64,
        /// Rows this chunk inserted.
        rows: u64,
    },
    /// A step finished.
    StepFinished {
        /// Step.
        step: CopyStep,
        /// Rows inserted.
        rows: u64,
    },
    /// Every row is in; commit and cache reload follow.
    Finalizing,
}

/// Receives a copy's progress; `false` stops the copy (it rolls back).
pub trait CopyObserver: Send + Sync {
    /// One event.
    fn event(&self, e: CopyEvent<'_>) -> bool;
}

/// Ignores events.
pub struct NoObserver;

impl CopyObserver for NoObserver {
    fn event(&self, _e: CopyEvent<'_>) -> bool {
        true
    }
}

/// The message of a copy into a tenant that already holds data.
pub fn not_empty_text(tenant: &str, total: Option<u64>) -> String {
    let held = match total {
        Some(1) => "1 resource".to_string(),
        Some(n) => format!("{n} resources"),
        None => "resources".to_string(),
    };
    format!(
        "Tenant {tenant} already holds {held} ({TARGET_HOLDS_DATA}, probably of a deleted endpoint). \
         Nothing was copied. Purge the leftover data and retry."
    )
}

/// The phrase that marks a copy refused because its target tenant holds
/// data (see [`not_empty_text`]); [`target_holds_data`] looks for it.
pub const TARGET_HOLDS_DATA: &str = "leftover data in the target tenant";

/// Whether a copy failure (run error text) was a non-empty target tenant,
/// which "purge leftover and retry" fixes.
pub fn target_holds_data(error: &str) -> bool {
    error.contains(TARGET_HOLDS_DATA)
}

/// A backend that can copy a tenant inside the database.
#[async_trait]
pub trait TenantCopier: Send + Sync {
    /// Copies; the target must be empty.
    async fn copy(
        &self,
        req: CopyRequest,
        observer: &dyn CopyObserver,
    ) -> Result<CopyReport, String>;
}

#[cfg(feature = "postgres")]
mod pg {
    use super::*;
    use helios_persistence::backends::postgres::{
        PostgresBackend, TenantCopyEvent, TenantCopyOptions, TenantCopyPlan, TenantCopyStep,
    };

    fn step(s: TenantCopyStep) -> CopyStep {
        match s {
            TenantCopyStep::Resources => CopyStep::Resources,
            TenantCopyStep::History => CopyStep::History,
            TenantCopyStep::SearchIndex => CopyStep::SearchIndex,
            TenantCopyStep::FullText => CopyStep::FullText,
            TenantCopyStep::Packages => CopyStep::Packages,
        }
    }

    fn plan(p: &TenantCopyPlan) -> CopyPlan {
        CopyPlan {
            resources_by_type: p.resources_by_type.clone(),
            history_rows: p.history_rows,
            search_index_rows: p.search_index_rows,
            package_rows: p.package_rows,
            steps: p.steps.iter().map(|s| step(*s)).collect(),
        }
    }

    /// What the backend says when the target tenant is not empty.
    const NOT_EMPTY_MARKER: &str = "already holds resources";

    /// The operator-facing message for a non-empty target: the count and the
    /// way out, never the storage error text.
    async fn not_empty_message(backend: &PostgresBackend, tenant: &str) -> String {
        use helios_persistence::core::ResourceStorage;
        use helios_persistence::tenant::{TenantContext, TenantId, TenantPermissions};
        let ctx = TenantContext::new(TenantId::new(tenant), TenantPermissions::full_access());
        let total: Option<u64> = backend
            .count_all_types(&ctx)
            .await
            .ok()
            .map(|c| c.iter().map(|(_, n)| *n).sum());
        not_empty_text(tenant, total)
    }

    #[async_trait]
    impl TenantCopier for PostgresBackend {
        async fn copy(
            &self,
            req: CopyRequest,
            observer: &dyn CopyObserver,
        ) -> Result<CopyReport, String> {
            let opts = TenantCopyOptions {
                include_history: req.include_history,
                resource_types: req.resource_types,
                copy_packages: req.copy_packages,
                require_empty_target: true,
                chunk_size: None,
            };
            let observe = |e: TenantCopyEvent<'_>| match e {
                TenantCopyEvent::Planned(p) => observer.event(CopyEvent::Planned(&plan(p))),
                TenantCopyEvent::StepStarted(s) => observer.event(CopyEvent::StepStarted(step(s))),
                TenantCopyEvent::Chunk {
                    step: s,
                    resource_type,
                    done,
                    rows,
                } => observer.event(CopyEvent::Chunk {
                    step: step(s),
                    resource_type,
                    done,
                    rows,
                }),
                TenantCopyEvent::StepFinished { step: s, rows } => {
                    observer.event(CopyEvent::StepFinished {
                        step: step(s),
                        rows,
                    })
                }
                TenantCopyEvent::Finalizing => observer.event(CopyEvent::Finalizing),
            };
            let r = match self
                .copy_tenant_observed(&req.source_tenant, &req.target_tenant, &opts, &observe)
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    let text = e.to_string();
                    if text.contains(NOT_EMPTY_MARKER) {
                        return Err(not_empty_message(self, &req.target_tenant).await);
                    }
                    return Err(text);
                }
            };
            Ok(CopyReport {
                resources: r.resources(),
                summary: r
                    .rows
                    .iter()
                    .map(|(t, n)| format!("{t}={n}"))
                    .collect::<Vec<_>>()
                    .join(", "),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::not_empty_text;

    #[test]
    fn a_non_empty_target_reads_as_a_human_message() {
        let m = not_empty_text("default1", Some(5555));
        assert!(
            m.starts_with("Tenant default1 already holds 5555 resources"),
            "{m}"
        );
        assert!(
            !m.contains("postgres") && !m.contains("internal error"),
            "{m}"
        );
        assert!(not_empty_text("t", Some(1)).contains("holds 1 resource "));
        assert!(not_empty_text("t", None).contains("holds resources"));
        assert!(super::target_holds_data(&format!(
            "storage copy failed: {m}"
        )));
        assert!(!super::target_holds_data("storage copy failed: disk full"));
    }
}
