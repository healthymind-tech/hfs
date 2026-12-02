//! PostgreSQL (feature `postgres`): `PgScanStore` passes the store
//! conformance suite over the real fork migration (`hm-0050`), and the job
//! lifecycle scenarios run on it with the PostgreSQL `cluster_jobs` queue —
//! including crash recovery between two instances sharing one database.
//!
//! Uses `HFS_TEST_PG_HOST` / `HFS_TEST_PG_PORT` when set, else a
//! `postgres:16-alpine` testcontainer.
#![cfg(feature = "postgres")]

mod common;

use std::sync::Arc;

use helios_persistence::backends::postgres::{PostgresBackend, PostgresConfig};
use helios_persistence::core::{ClusterJobStore, JobKind, ResourceStorage, WorkerId};
use helios_validation_scan::pg::PgScanStore;
use helios_validation_scan::{ScanStore, store::conformance};
use tokio::sync::{Mutex, OnceCell};

use common::scenarios;

/// `claim_next` drains one shared queue: serialize the tests of this file.
static LOCK: Mutex<()> = Mutex::const_new(());

struct SharedPg {
    host: String,
    port: u16,
    _container: Option<testcontainers::ContainerAsync<testcontainers_modules::postgres::Postgres>>,
}

static SHARED: OnceCell<SharedPg> = OnceCell::const_new();

fn pg_config(host: &str, port: u16) -> PostgresConfig {
    PostgresConfig {
        host: host.to_string(),
        port,
        dbname: "postgres".to_string(),
        user: "postgres".to_string(),
        password: Some("postgres".to_string()),
        max_connections: 8,
        ..Default::default()
    }
}

async fn shared() -> &'static SharedPg {
    SHARED
        .get_or_init(|| async {
            use testcontainers::ImageExt;
            use testcontainers::runners::AsyncRunner;
            let (host, port, container) = if let Ok(host) = std::env::var("HFS_TEST_PG_HOST") {
                let port = std::env::var("HFS_TEST_PG_PORT")
                    .ok()
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(5432);
                (host, port, None)
            } else {
                let c = testcontainers_modules::postgres::Postgres::default()
                    .with_tag("16-alpine")
                    .start()
                    .await
                    .expect("postgres container");
                let port = c.get_host_port_ipv4(5432).await.unwrap();
                let host = c.get_host().await.unwrap().to_string();
                (host, port, Some(c))
            };
            PostgresBackend::new(pg_config(&host, port))
                .await
                .expect("backend")
                .init_schema()
                .await
                .expect("schema");
            SharedPg {
                host,
                port,
                _container: container,
            }
        })
        .await
}

/// A fresh handle on the shared database (two calls = two instances).
async fn instance() -> (Arc<dyn ScanStore>, Arc<dyn ClusterJobStore>) {
    let s = shared().await;
    let backend = PostgresBackend::new(pg_config(&s.host, s.port))
        .await
        .expect("backend");
    let store: Arc<dyn ScanStore> = Arc::new(PgScanStore::new(backend.shared_pool()));
    let cluster = backend.cluster_job_store().expect("pg cluster job store");
    // Leave no claimable scan job behind from an earlier test.
    while let Ok(Some((lease, _))) = cluster
        .claim_next(
            JobKind::ValidationScan,
            &WorkerId::new("drain"),
            std::time::Duration::from_secs(1),
        )
        .await
    {
        let _ = cluster.complete(&lease, serde_json::json!({})).await;
    }
    (store, cluster)
}

#[tokio::test]
async fn pg_store_conforms() {
    let _g = LOCK.lock().await;
    let (store, _) = instance().await;
    conformance::run(store.as_ref(), &uuid::Uuid::new_v4().to_string()).await;
}

#[tokio::test]
async fn pg_full_run() {
    let _g = LOCK.lock().await;
    let (s, c) = instance().await;
    scenarios::full_run(s, c).await;
}

#[tokio::test]
async fn pg_pause_resume() {
    let _g = LOCK.lock().await;
    let (s, c) = instance().await;
    scenarios::pause_resume(s, c).await;
}

#[tokio::test]
async fn pg_cancel() {
    let _g = LOCK.lock().await;
    let (s, c) = instance().await;
    scenarios::cancel(s, c).await;
}

#[tokio::test]
async fn pg_crash_recovery_across_instances() {
    let _g = LOCK.lock().await;
    let (s, c) = instance().await;
    scenarios::crash_recovery(s, c).await;
}

#[tokio::test]
async fn pg_limits() {
    let _g = LOCK.lock().await;
    let (s, c) = instance().await;
    scenarios::limits(s, c).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pg_background_workers() {
    let _g = LOCK.lock().await;
    let (s, c) = instance().await;
    scenarios::background_workers(s, c).await;
}

#[tokio::test]
async fn pg_package_and_audit_event_exclusions() {
    let _g = LOCK.lock().await;
    let (s, c) = instance().await;
    scenarios::exclusions(s, c).await;
}
