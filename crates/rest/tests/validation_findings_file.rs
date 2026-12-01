//! `HFS_VALIDATION_LOG_FILE`: write-path validation findings reach the NDJSON
//! file through the REST surface. One test in its own binary: the file is a
//! process-wide setting read once from the environment.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum_test::TestServer;
use helios_persistence::backends::sqlite::{SqliteBackend, SqliteBackendConfig};
use helios_rest::config::ValidationConfig;
use helios_rest::{MultitenancyConfig, ServerConfig, TenantRoutingMode};
use serde_json::{Value, json};

fn create_test_server(mode: &str) -> TestServer {
    let data_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.join("data"))
        .unwrap_or_else(|| PathBuf::from("data"));
    let backend = SqliteBackend::with_config(
        ":memory:",
        SqliteBackendConfig {
            data_dir: Some(data_dir),
            ..Default::default()
        },
    )
    .expect("Failed to create SQLite backend");
    backend.init_schema().expect("Failed to init schema");
    let config = ServerConfig {
        multitenancy: MultitenancyConfig {
            routing_mode: TenantRoutingMode::HeaderOnly,
            ..Default::default()
        },
        base_url: "http://localhost:8080".to_string(),
        default_tenant: "test-tenant".to_string(),
        validation: ValidationConfig {
            mode: mode.to_string(),
            ..Default::default()
        },
        ..ServerConfig::for_testing()
    };
    let state = helios_rest::AppState::new(Arc::new(backend), config);
    let app = helios_rest::routing::fhir_routes::create_routes(state);
    TestServer::new(app).expect("Failed to create test server")
}

fn rows(path: &Path, at_least: usize) -> Vec<Value> {
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        let rows: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).expect("every line is one JSON object"))
            .collect();
        if rows.len() >= at_least || Instant::now() > until {
            return rows;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[tokio::test]
async fn findings_of_creates_bundles_and_rejections_land_in_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("validation-findings.ndjson");
    // SAFETY: the only test of this binary, before anything reads the
    // environment on another thread.
    unsafe { std::env::set_var("HFS_VALIDATION_LOG_FILE", &path) };

    let invalid = json!({
        "resourceType": "Patient",
        "bogusElement": true,
        "name": [{"family": "Do-Not-Log-Me"}]
    });

    // log mode: the write proceeds, the finding is recorded as accepted.
    let server = create_test_server("log");
    server
        .post("/Patient")
        .json(&invalid)
        .await
        .assert_status(axum::http::StatusCode::CREATED);
    let bundle = json!({
        "resourceType": "Bundle",
        "type": "transaction",
        "entry": [{
            "fullUrl": "urn:uuid:5b0e2a52-1d5e-4b7e-9b51-7f4f8f2a9a01",
            "resource": {"resourceType": "Patient", "id": "tx-1", "bogusElement": true},
            "request": {"method": "PUT", "url": "Patient/tx-1"}
        }]
    });
    server.post("/").json(&bundle).await.assert_status_ok();

    // enforce: the write is refused, the finding is recorded as rejected.
    let server = create_test_server("enforce");
    server
        .put("/Patient/enf-1")
        .json(&json!({"resourceType": "Patient", "id": "enf-1", "bogusElement": true}))
        .await
        .assert_status_unprocessable_entity();

    let rows = rows(&path, 3);
    let bogus: Vec<&Value> = rows
        .iter()
        .filter(|r| r["path"] == "Patient.bogusElement")
        .collect();
    assert_eq!(bogus.len(), 3, "{rows:#?}");

    let create = bogus[0];
    assert_eq!(create["interaction"], "create");
    assert_eq!(create["tenant"], "test-tenant");
    assert_eq!(create["resource_type"], "Patient");
    assert_eq!(create["outcome"], "accepted");
    assert_eq!(create["severity"], "error");
    assert!(create["kind"].as_str().is_some_and(|k| !k.is_empty()));
    assert!(create["message"].as_str().is_some_and(|m| !m.is_empty()));
    assert!(create["ts"].as_str().is_some());
    assert!(create["profiles"].is_array());

    let entry = bogus[1];
    assert_eq!(entry["interaction"], "transaction-entry");
    assert_eq!(entry["resource_id"], "tx-1");

    let rejected = bogus[2];
    assert_eq!(rejected["interaction"], "update");
    assert_eq!(rejected["resource_id"], "enf-1");
    assert_eq!(rejected["outcome"], "rejected");

    let text = std::fs::read_to_string(&path).unwrap();
    assert!(
        !text.contains("Do-Not-Log-Me"),
        "no resource content: {text}"
    );
}
