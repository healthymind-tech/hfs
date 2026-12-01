//! Validation scans over the admin API on PostgreSQL: resources read by the
//! PostgreSQL export reader, scans in `hfs_validation_scans` (fork migration
//! `hm-0050`), runs in `cluster_jobs`. See `validation_scan_suite`.
//!
//! PostgreSQL: `HFS_TEST_PG_HOST`/`HFS_TEST_PG_PORT`, else a `postgres:16`
//! testcontainer.

#![cfg(feature = "postgres")]

#[path = "validation_scan_suite/mod.rs"]
mod suite;

#[path = "common/container_cleanup.rs"]
mod container_cleanup;

use std::sync::Arc;

use helios_persistence::backends::postgres::{PostgresBackend, PostgresConfig};
use helios_persistence::core::ResourceStorage;
use helios_validation_scan::pg::PgScanStore;
use testcontainers::ImageExt;
use testcontainers::runners::AsyncRunner;
use testcontainers_modules::postgres::Postgres;

#[tokio::test]
async fn validation_scans_over_postgres() {
    let (host, port, _container) = if let Ok(host) = std::env::var("HFS_TEST_PG_HOST") {
        let port = std::env::var("HFS_TEST_PG_PORT")
            .ok()
            .and_then(|p| p.parse().ok())
            .unwrap_or(5432);
        (host, port, None)
    } else {
        let c = container_cleanup::with_cleanup_label(Postgres::default().with_tag("16-alpine"))
            .start()
            .await
            .expect("postgres container");
        (
            c.get_host().await.unwrap().to_string(),
            c.get_host_port_ipv4(5432).await.unwrap(),
            Some(c),
        )
    };
    let cfg = |db: &str| PostgresConfig {
        host: host.clone(),
        port,
        dbname: db.to_string(),
        user: "postgres".into(),
        password: Some("postgres".into()),
        max_connections: 8,
        data_dir: Some(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../data")),
        ..Default::default()
    };
    let db = format!("hm_vscan_{}", uuid::Uuid::new_v4().simple());
    let admin = PostgresBackend::new(cfg("postgres")).await.unwrap();
    admin
        .get_client()
        .await
        .unwrap()
        .batch_execute(&format!("CREATE DATABASE {db}"))
        .await
        .unwrap();
    let backend = Arc::new(PostgresBackend::new(cfg(&db)).await.unwrap());
    backend.init_schema().await.unwrap();
    let cluster = backend.cluster_job_store().unwrap();
    let store = Arc::new(PgScanStore::new(backend.shared_pool()));
    let h = suite::harness(backend, store, cluster).await;
    suite::run(h).await;
}
