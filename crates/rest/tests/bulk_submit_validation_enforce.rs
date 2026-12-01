//! FINDING (validation-scan work, 2026-12): `$bulk-submit` does **not** run
//! the write-path validator, even with `HFS_VALIDATION_MODE=enforce`.
//!
//! The same invalid Patient that a direct `POST /Patient` refuses with `422`
//! is stored by a `$bulk-submit` import, and the import's status reports it
//! as a success. The submit worker lives in `helios-persistence`
//! (`DefaultSubmitWorker`), which has no access to the REST layer's
//! `ValidationService`; its only per-line checks are JSON parsing and the
//! declared resource type. Enforce mode therefore does not guard bulk
//! imports — the Import page of the console uses this same operation.
//!
//! This test pins the current behaviour. If import validation is added, it
//! is expected to fail and should be turned around (the invalid line then
//! counts as a `validation-error`).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::http::StatusCode;
use axum_test::TestServer;
use helios_persistence::backends::local_fs::LocalFsOutputStore;
use helios_persistence::backends::sqlite::{SqliteBackend, SqliteBackendConfig};
use helios_persistence::core::{
    BulkSubmitJobStore, DefaultSubmitWorker, ExportOutputStore, RemoteFile, RemoteManifest,
    ResourceStorage, SubmitClaimStrategy, SubmitInputFetcher, WorkerId,
};
use helios_persistence::error::StorageResult;
use helios_persistence::tenant::{TenantContext, TenantId, TenantPermissions};
use helios_rest::ServerConfig;
use helios_rest::bulk_export_auth::BearerScopeAuth;
use helios_rest::config::{BulkSubmitConfig, MultitenancyConfig, TenantRoutingMode};
use serde_json::{Value, json};

/// Unknown element `foo` and an impossible `birthDate`: invalid under every
/// validation setting.
const INVALID_PATIENT: &str =
    r#"{"resourceType":"Patient","id":"imp-bad","foo":"x","birthDate":"yesterday"}"#;
const VALID_PATIENT: &str = r#"{"resourceType":"Patient","id":"imp-ok","gender":"female"}"#;

struct Fetcher(Vec<u8>);

#[async_trait]
impl SubmitInputFetcher for Fetcher {
    async fn fetch_manifest(
        &self,
        _url: &str,
        _headers: &[(String, String)],
        _oauth: &[String],
        _encryption_key: Option<&Value>,
    ) -> StorageResult<RemoteManifest> {
        Ok(RemoteManifest {
            requires_access_token: false,
            output: vec![RemoteFile {
                resource_type: Some("Patient".to_string()),
                url: "https://provider/patients.ndjson".to_string(),
                count: Some(2),
            }],
            deleted: vec![],
        })
    }

    async fn open_file_stream(
        &self,
        _url: &str,
        _headers: &[(String, String)],
        _requires_access_token: bool,
        _oauth: &[String],
        _encryption_key: Option<&Value>,
    ) -> StorageResult<(Box<dyn tokio::io::AsyncBufRead + Send + Unpin>, Option<u64>)> {
        let data = self.0.clone();
        let len = data.len() as u64;
        Ok((
            Box::new(tokio::io::BufReader::new(std::io::Cursor::new(data))),
            Some(len),
        ))
    }
}

fn tenant() -> TenantContext {
    TenantContext::new(
        TenantId::new("test-tenant"),
        TenantPermissions::full_access(),
    )
}

#[tokio::test]
async fn bulk_submit_stores_resources_enforce_mode_rejects() {
    let data_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.join("data"))
        .unwrap();
    let backend = Arc::new(
        SqliteBackend::with_config(
            ":memory:",
            SqliteBackendConfig {
                data_dir: Some(data_dir),
                ..Default::default()
            },
        )
        .unwrap(),
    );
    backend.init_schema().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let output = Arc::new(LocalFsOutputStore::new(tmp.path(), "http://localhost:8080"));
    let fetcher = Arc::new(Fetcher(
        format!("{VALID_PATIENT}\n{INVALID_PATIENT}\n").into_bytes(),
    ));
    let mut config = ServerConfig {
        multitenancy: MultitenancyConfig {
            routing_mode: TenantRoutingMode::HeaderOnly,
            ..Default::default()
        },
        base_url: "http://localhost:8080".to_string(),
        default_tenant: "test-tenant".to_string(),
        bulk_submit: BulkSubmitConfig::default(),
        ..ServerConfig::for_testing()
    };
    config.validation.mode = "enforce".to_string();
    let state = helios_rest::AppState::new(Arc::clone(&backend), config).with_bulk_submit(
        backend.clone() as Arc<dyn BulkSubmitJobStore>,
        fetcher.clone() as Arc<dyn SubmitInputFetcher>,
        output.clone() as Arc<dyn ExportOutputStore>,
        Arc::new(BearerScopeAuth),
    );
    let server = TestServer::new(helios_rest::routing::fhir_routes::create_routes(state)).unwrap();

    // 1. Enforce is on: the REST write path refuses the invalid Patient.
    let direct = server
        .put("/Patient/imp-bad")
        .json(&serde_json::from_str::<Value>(INVALID_PATIENT).unwrap())
        .await;
    assert_eq!(direct.status_code(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        backend
            .read(&tenant(), "Patient", "imp-bad")
            .await
            .unwrap()
            .is_none()
    );

    // 2. The same resource through $bulk-submit.
    let kick = server
        .post("/$bulk-submit")
        .json(&json!({
            "resourceType": "Parameters",
            "parameter": [
                {"name": "submitter", "valueIdentifier": {"system": "http://ehr", "value": "ehr-1"}},
                {"name": "submissionId", "valueString": "enforce-1"},
                {"name": "manifestUrl", "valueUrl": "https://provider/manifest.json"},
                {"name": "fhirBaseUrl", "valueUrl": "https://provider/fhir"},
                {"name": "submissionStatus", "valueCoding": {
                    "system": "http://hl7.org/fhir/event-status", "code": "completed"}}
            ]
        }))
        .await;
    assert_eq!(kick.status_code(), StatusCode::OK, "{}", kick.text());
    let worker_id = WorkerId::new("enforce-worker");
    let worker = DefaultSubmitWorker::new(
        backend.clone(),
        fetcher.clone(),
        output.clone(),
        worker_id.clone(),
    );
    let mut runs = 0;
    while let Some(lease) = backend
        .claim_next_manifest(&worker_id, Duration::from_secs(60))
        .await
        .unwrap()
    {
        worker.run_job(lease).await.unwrap();
        runs += 1;
    }
    assert_eq!(runs, 1);

    // FINDING: the invalid Patient is stored despite enforce mode.
    let stored = backend
        .read(&tenant(), "Patient", "imp-bad")
        .await
        .unwrap()
        .expect("FINDING: $bulk-submit bypasses enforce-mode validation");
    assert_eq!(stored.content()["foo"], "x");
    assert_eq!(stored.content()["birthDate"], "yesterday");
    assert!(
        backend
            .read(&tenant(), "Patient", "imp-ok")
            .await
            .unwrap()
            .is_some()
    );
    // And updating it afterwards through REST is refused: the 422 trap the
    // validation scan exists to find before enforce is switched on.
    let update = server
        .put("/Patient/imp-bad")
        .json(&serde_json::from_str::<Value>(INVALID_PATIENT).unwrap())
        .await;
    assert_eq!(update.status_code(), StatusCode::UNPROCESSABLE_ENTITY);
}
