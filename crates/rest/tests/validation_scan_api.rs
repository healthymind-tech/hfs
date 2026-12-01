//! Validation scans over the admin API on SQLite storage (the memory scan
//! store and queue a SQLite deployment uses). See `validation_scan_suite`.

#[path = "validation_scan_suite/mod.rs"]
mod suite;

use std::sync::Arc;

use helios_persistence::backends::sqlite::SqliteBackend;
use helios_persistence::core::cluster_job_store::testing::InMemoryClusterJobStore;
use helios_validation_scan::MemoryScanStore;

#[tokio::test]
async fn validation_scans_over_sqlite() {
    let backend = Arc::new(SqliteBackend::in_memory().unwrap());
    backend.init_schema().unwrap();
    let h = suite::harness(
        backend,
        Arc::new(MemoryScanStore::new()),
        Arc::new(InMemoryClusterJobStore::new()),
    )
    .await;
    suite::run(h).await;
}
