//! Validation scans of endpoints' stored resources (`helios-validation-scan`):
//! builds the scan service and installs it process-wide for the admin API
//! (`/admin/endpoints/{name}/validation-scans/**`) and the console
//! (`/ui/e/{name}/data/validation-scan`). The REST app hands it the server's
//! storage and validator when it is built, which starts the workers.
//!
//! Inert unless `HFS_MANAGER=on`; workers run unless
//! `HFS_VALIDATION_SCAN_ENABLED=false`. On PostgreSQL scans live in
//! `hfs_validation_scans` / `hfs_validation_scan_failures` (fork migration
//! `hm-0050`) and run as `cluster_jobs`, so any instance works any scan; on
//! other backends store and queue are in memory (single instance), like
//! sync.

use std::sync::Arc;

use helios_persistence::core::ClusterJobStore;
use helios_validation_scan::{MemoryScanStore, ScanConfig, ScanService, ScanStore};
use tracing::{info, warn};

use super::ManagerContext;

/// Builds and registers the scan service. `None` when the manager is off.
pub fn install_validation_scan(
    manager: Option<&ManagerContext>,
    cluster: Option<Arc<dyn ClusterJobStore>>,
    pg_store: Option<Arc<dyn ScanStore>>,
) -> Option<Arc<ScanService>> {
    let ctx = manager?;
    let cfg = ScanConfig::from_env();
    let shared = pg_store.is_some() && cluster.is_some();
    let store = pg_store.unwrap_or_else(|| Arc::new(MemoryScanStore::new()));
    let cluster: Arc<dyn ClusterJobStore> = cluster.unwrap_or_else(|| {
        Arc::new(
            helios_persistence::core::cluster_job_store::testing::InMemoryClusterJobStore::new(),
        )
    });
    let service = Arc::new(ScanService::new(
        store,
        cluster,
        ctx.registry.clone(),
        cfg.clone(),
        helios_rest::cluster_sync::instance_id().to_string(),
    ));
    if !helios_validation_scan::install_global(service.clone()) {
        warn!("validation scan service already installed; keeping the first one");
        return helios_validation_scan::global();
    }
    info!(
        cluster_shared = shared,
        workers = if cfg.enabled { cfg.workers } else { 0 },
        concurrency = cfg.defaults.concurrency,
        max_per_second = cfg.defaults.max_per_second,
        "validation scans installed (/admin/endpoints/{{name}}/validation-scans)"
    );
    Some(service)
}
