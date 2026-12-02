//! The validation scan suite, run over SQLite (`validation_scan_api.rs`)
//! and PostgreSQL (`validation_scan_postgres.rs`): the real validator and
//! the real storage reader behind the admin API.
//!
//! Three endpoints hold the same stored data, written straight to storage
//! (as if validation had been off when it was written):
//!
//! | endpoint | validation | expected invalid |
//! |---|---|---|
//! | `default` | inherits the server (mode off) | bad1, bad2, o2 |
//! | `logep` | own section, mode `log` | bad1, bad2, o2 |
//! | `strict` | mode `log`, Observation must meet `vitalsigns` | bad1, bad2, o1, o2 |
//!
//! The scan validates as `enforce` whatever the endpoint's mode, with the
//! endpoint's own required profiles.
//!
//! A fourth endpoint, `pkgep`, also holds an invalid `AuditEvent` and two
//! invalid resources a package "installed" (`hfs_package_resources` rows):
//! the default scan skips all three and counts them separately.
#![allow(dead_code)]

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use helios_endpoints::model::{
    EndpointSpec, ProfileRequirement, TerminologyValidation, ValidationMode, ValidationSettings,
};
use helios_endpoints::name::EndpointName;
use helios_endpoints::registry::EndpointRegistry;
use helios_endpoints::store::{Actor, EndpointStore, MemoryEndpointStore, ensure_default_endpoint};
use helios_fhir::FhirVersion;
use helios_persistence::core::{ClusterJobStore, ExportDataProvider, ResourceStorage, WorkerId};
use helios_persistence::tenant::{TenantContext, TenantId, TenantPermissions};
use helios_rest::handlers::admin_endpoints::AdminEndpointsState;
use helios_rest::handlers::admin_endpoints::authz::AdminCredentialAuthorizer;
use helios_rest::validation::ValidationService;
use helios_validation_scan::{ScanConfig, ScanService, ScanStore};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

pub const VITALS: &str = "http://hl7.org/fhir/StructureDefinition/vitalsigns";

fn tenant(t: &str) -> TenantContext {
    TenantContext::new(TenantId::new(t), TenantPermissions::full_access())
}

fn named(name: &str, required: bool) -> EndpointSpec {
    let mut s = EndpointSpec::named(EndpointName::parse(name).unwrap(), name);
    s.validation = Some(ValidationSettings {
        mode: ValidationMode::Log,
        terminology: TerminologyValidation::Off,
        stored_profiles: true,
        required_profiles: if required {
            vec![ProfileRequirement {
                resource_type: "Observation".into(),
                profile: VITALS.into(),
            }]
        } else {
            Vec::new()
        },
    });
    s
}

/// The stored data of every endpoint.
pub fn fixtures() -> Vec<Value> {
    vec![
        json!({"resourceType": "Patient", "id": "ok1", "gender": "male"}),
        json!({"resourceType": "Patient", "id": "ok2", "birthDate": "1980-01-01"}),
        json!({"resourceType": "Patient", "id": "bad1", "foo": "not an element"}),
        json!({"resourceType": "Patient", "id": "bad2", "birthDate": "yesterday"}),
        json!({"resourceType": "Observation", "id": "o1", "status": "final", "code": {"text": "x"}}),
        json!({"resourceType": "Observation", "id": "o2", "code": {"text": "no status"}}),
    ]
}

pub struct Harness {
    pub app: Router,
    pub service: Arc<ScanService>,
}

/// Endpoints, data, the scan service (installed process-wide, workers
/// driven by hand) and the admin router over `storage`.
pub async fn harness<S>(
    storage: Arc<S>,
    scan_store: Arc<dyn ScanStore>,
    cluster: Arc<dyn ClusterJobStore>,
) -> Harness
where
    S: ResourceStorage
        + ExportDataProvider
        + helios_persistence::core::package_registry::PackageStore
        + Send
        + Sync
        + 'static,
{
    let endpoints: Arc<dyn EndpointStore> = Arc::new(MemoryEndpointStore::new());
    ensure_default_endpoint(
        endpoints.as_ref(),
        "default",
        helios_endpoints::FhirRelease::R4,
    )
    .await
    .unwrap();
    for (n, req) in [("logep", false), ("strict", true), ("pkgep", false)] {
        endpoints
            .create(named(n, req), &Actor::bootstrap())
            .await
            .unwrap();
    }
    for t in ["default", "logep", "strict"] {
        for r in fixtures() {
            let rt = r["resourceType"].as_str().unwrap().to_string();
            let id = r["id"].as_str().unwrap().to_string();
            storage
                .create_or_update(&tenant(t), &rt, &id, r, FhirVersion::R4)
                .await
                .unwrap();
        }
        // A deleted resource is not scanned.
        storage
            .create_or_update(
                &tenant(t),
                "Patient",
                "gone",
                json!({"resourceType": "Patient", "id": "gone", "foo": 1}),
                FhirVersion::R4,
            )
            .await
            .unwrap();
        storage.delete(&tenant(t), "Patient", "gone").await.unwrap();
    }
    // pkgep: an invalid AuditEvent, and two invalid package resources.
    let extra = [
        json!({"resourceType": "AuditEvent", "id": "ae1", "foo": 1}),
        json!({"resourceType": "StructureDefinition", "id": "pkg-sd", "foo": 1}),
        json!({"resourceType": "Patient", "id": "pkg-example", "foo": 1}),
    ];
    for r in fixtures().into_iter().chain(extra) {
        let rt = r["resourceType"].as_str().unwrap().to_string();
        let id = r["id"].as_str().unwrap().to_string();
        storage
            .create_or_update(&tenant("pkgep"), &rt, &id, r, FhirVersion::R4)
            .await
            .unwrap();
    }
    {
        use helios_persistence::core::package_registry::{
            PackageResourceRecord, TARGET_HFS,
        };
        let row = |rt: &str, id: &str, preexisting: bool| PackageResourceRecord {
            target: TARGET_HFS.into(),
            resource_type: rt.into(),
            resource_id: id.into(),
            url: None,
            version: None,
            preexisting,
        };
        storage
            .add_package_resources(
                "pkgep",
                "test.pkg",
                "1.0.0",
                &[
                    row("StructureDefinition", "pkg-sd", false),
                    row("Patient", "pkg-example", false),
                    // The operator's own resource a package also shipped:
                    // still scanned.
                    row("Patient", "bad1", true),
                ],
            )
            .await
            .unwrap();
    }
    let registry = Arc::new(EndpointRegistry::load(endpoints.as_ref()).await.unwrap());
    let mut cfg = ScanConfig::from_lookup(&|_| None);
    cfg.enabled = false;
    cfg.defaults.max_per_second = 0;
    cfg.defaults.page_size = 10;
    let service = Arc::new(ScanService::new(
        scan_store,
        cluster,
        registry.clone(),
        cfg,
        "api-test",
    ));
    assert!(
        helios_validation_scan::install_global(service.clone()),
        "one harness per test binary"
    );
    let packages: Arc<dyn helios_persistence::core::package_registry::PackageStore> =
        storage.clone();
    assert!(helios_rest::validation_scan::install(
        storage,
        Arc::new(ValidationService::new()),
        FhirVersion::R4,
        Some(packages),
    ));
    let state = AdminEndpointsState::builder(endpoints, registry)
        .authorizer(Arc::new(
            AdminCredentialAuthorizer::new(None).allow_anonymous(true),
        ))
        .build();
    Harness {
        app: helios_rest::routing::admin_endpoints::routes(state),
        service,
    }
}

pub async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let req = Request::builder().method(method).uri(uri);
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, headers, bytes)
}

pub async fn json_call(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (s, _, b) = call(app, method, uri, body).await;
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn drain(h: &Harness) {
    while h.service.work_next(&WorkerId::new("w")).await.unwrap() {}
}

fn failing_ids(v: &Value) -> Vec<String> {
    v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            format!(
                "{}/{}",
                f["resourceType"].as_str().unwrap(),
                f["resourceId"].as_str().unwrap()
            )
        })
        .collect()
}

/// Runs one endpoint's scan to the end over the API and returns its id.
async fn scan(h: &Harness, ep: &str) -> String {
    let (s, headers, body) = call(
        &h.app,
        "POST",
        &format!("/admin/endpoints/{ep}/validation-scans"),
        None,
    )
    .await;
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    assert_eq!(
        headers["location"],
        format!("/admin/endpoints/{ep}/validation-scans/{id}")
    );
    assert_eq!(v["state"], "queued");
    drain(h).await;
    id
}

/// The whole suite.
pub async fn run(h: Harness) {
    let app = &h.app;

    // Settings preview: each endpoint's own section, or the server's.
    let (s, v) = json_call(
        app,
        "GET",
        "/admin/endpoints/default/validation-scans",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["settings"]["inherited"], true);
    assert_eq!(v["settings"]["mode"], "off");
    assert_eq!(v["scans"], json!([]));
    let (_, v) = json_call(app, "GET", "/admin/endpoints/logep/validation-scans", None).await;
    assert_eq!(v["settings"]["inherited"], false);
    assert_eq!(v["settings"]["mode"], "log");
    assert_eq!(v["settings"]["terminology"], "off");
    assert_eq!(v["settings"]["requiredProfiles"], json!([]));
    let (_, v) = json_call(app, "GET", "/admin/endpoints/strict/validation-scans", None).await;
    assert_eq!(v["settings"]["requiredProfiles"][0]["profile"], VITALS);

    // The log-mode endpoint: base validation only.
    let id = scan(&h, "logep").await;
    let (s, v) = json_call(
        app,
        "GET",
        &format!("/admin/endpoints/logep/validation-scans/{id}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["state"], "completed", "{v}");
    assert_eq!(v["percent"], 100);
    assert_eq!(
        v["counters"]["planned"], 6,
        "the deleted resource is not planned"
    );
    assert_eq!(v["counters"]["scanned"], 6);
    assert_eq!(v["counters"]["invalid"], 3, "{}", v["counters"]);
    assert_eq!(v["verdict"]["safeToEnforce"], false);
    assert_eq!(v["verdict"]["text"], "3 invalid of 6 scanned");
    assert_eq!(v["settings"]["mode"], "log");
    let (_, f) = json_call(
        app,
        "GET",
        &format!("/admin/endpoints/logep/validation-scans/{id}/failures"),
        None,
    )
    .await;
    assert_eq!(f["total"], 3);
    assert_eq!(
        failing_ids(&f),
        vec!["Observation/o2", "Patient/bad1", "Patient/bad2"]
    );
    let o2 = &f["items"][0];
    assert!(o2["errorCount"].as_u64().unwrap() >= 1);
    assert_eq!(o2["versionId"], "1");
    assert!(
        o2["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["path"].as_str().unwrap().contains("status")),
        "{o2}"
    );

    // Summary.
    let (s, sum) = json_call(
        app,
        "GET",
        &format!("/admin/endpoints/logep/validation-scans/{id}/summary"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(sum["totals"]["invalid"], 3);
    let by_type: Vec<(String, u64)> = sum["byType"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t["resourceType"].as_str().unwrap().to_string(),
                t["invalid"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        by_type,
        vec![("Observation".into(), 1), ("Patient".into(), 2)]
    );
    let issues = sum["issues"].as_array().unwrap();
    assert!(!issues.is_empty());
    assert_eq!(issues[0]["severity"], "error");
    let code = issues[0]["code"].as_str().unwrap().to_string();

    // Filters: by type and by issue code.
    let (_, f) = json_call(
        app,
        "GET",
        &format!("/admin/endpoints/logep/validation-scans/{id}/failures?type=Patient&_count=1"),
        None,
    )
    .await;
    assert_eq!(
        (f["total"].as_u64(), f["items"].as_array().unwrap().len()),
        (Some(2), 1)
    );
    let (_, f) = json_call(
        app,
        "GET",
        &format!(
            "/admin/endpoints/logep/validation-scans/{id}/failures?type=Patient&_count=1&_offset=1"
        ),
        None,
    )
    .await;
    assert_eq!(failing_ids(&f), vec!["Patient/bad2"]);
    let (_, f) = json_call(
        app,
        "GET",
        &format!("/admin/endpoints/logep/validation-scans/{id}/failures?code={code}"),
        None,
    )
    .await;
    let n = f["total"].as_u64().unwrap();
    assert!(
        n >= 1
            && f["items"].as_array().unwrap().iter().all(|i| i["codes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c == code.as_str()))
    );
    let (_, f) = json_call(
        app,
        "GET",
        &format!("/admin/endpoints/logep/validation-scans/{id}/failures?code=no-such-code"),
        None,
    )
    .await;
    assert_eq!(f["total"], 0);

    // Exports.
    let (s, h1, csv) = call(
        app,
        "GET",
        &format!("/admin/endpoints/logep/validation-scans/{id}/export?format=csv"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(h1["content-type"].to_str().unwrap().starts_with("text/csv"));
    assert!(
        h1["content-disposition"]
            .to_str()
            .unwrap()
            .contains("attachment")
    );
    let csv = String::from_utf8(csv).unwrap();
    assert!(csv.starts_with(helios_validation_scan::export::CSV_HEADER));
    assert!(csv.contains("Patient,bad1,1,"));
    let (s, h2, nd) = call(
        app,
        "GET",
        &format!("/admin/endpoints/logep/validation-scans/{id}/export?format=ndjson&type=Patient"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h2["content-type"], "application/x-ndjson");
    assert_eq!(String::from_utf8(nd).unwrap().lines().count(), 2);
    let (s, _) = json_call(
        app,
        "GET",
        &format!("/admin/endpoints/logep/validation-scans/{id}/export?format=xlsx"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // The endpoint with a required profile: o1 fails vitalsigns there.
    let sid = scan(&h, "strict").await;
    let (_, v) = json_call(
        app,
        "GET",
        &format!("/admin/endpoints/strict/validation-scans/{sid}"),
        None,
    )
    .await;
    assert_eq!(v["state"], "completed");
    assert_eq!(v["counters"]["invalid"], 4, "{}", v["counters"]);
    let (_, f) = json_call(
        app,
        "GET",
        &format!("/admin/endpoints/strict/validation-scans/{sid}/failures?type=Observation"),
        None,
    )
    .await;
    assert_eq!(failing_ids(&f), vec!["Observation/o1", "Observation/o2"]);
    let o1 = &f["items"][0];
    assert!(
        o1["issues"].to_string().contains("vitalsigns"),
        "the failure names the required profile: {o1}"
    );
    // The default endpoint (inherits the server, mode off) is scanned as
    // enforce would validate it, too.
    let did = scan(&h, "default").await;
    let (_, v) = json_call(
        app,
        "GET",
        &format!("/admin/endpoints/default/validation-scans/{did}"),
        None,
    )
    .await;
    assert_eq!(v["counters"]["invalid"], 3);
    // A scan of another endpoint is not found under this one.
    let (s, _) = json_call(
        app,
        "GET",
        &format!("/admin/endpoints/logep/validation-scans/{sid}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Type subset.
    let (s, v) = json_call(
        app,
        "POST",
        "/admin/endpoints/logep/validation-scans",
        Some(json!({"resourceTypes": ["Observation"], "concurrency": 4})),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    assert_eq!(v["limits"]["concurrency"], 4);
    let tid = v["id"].as_str().unwrap().to_string();
    // One active scan per endpoint.
    let (s, oo) = json_call(app, "POST", "/admin/endpoints/logep/validation-scans", None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{oo}");
    assert_eq!(oo["resourceType"], "OperationOutcome");
    // Pause (queued: at once), resume, run.
    let (s, v) = json_call(
        app,
        "POST",
        &format!("/admin/endpoints/logep/validation-scans/{tid}/$pause"),
        None,
    )
    .await;
    assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("paused")));
    drain(&h).await;
    let (_, v) = json_call(
        app,
        "POST",
        &format!("/admin/endpoints/logep/validation-scans/{tid}/$resume"),
        None,
    )
    .await;
    assert_eq!(v["state"], "queued");
    drain(&h).await;
    let (_, v) = json_call(
        app,
        "GET",
        &format!("/admin/endpoints/logep/validation-scans/{tid}"),
        None,
    )
    .await;
    assert_eq!(v["state"], "completed");
    assert_eq!(v["counters"]["planned"], 2);
    assert_eq!(v["counters"]["invalid"], 1);
    // Lifecycle errors.
    let (s, _) = json_call(
        app,
        "POST",
        &format!("/admin/endpoints/logep/validation-scans/{tid}/$resume"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (_, v) = json_call(app, "POST", "/admin/endpoints/logep/validation-scans", None).await;
    let cid = v["id"].as_str().unwrap().to_string();
    let (s, v) = json_call(
        app,
        "POST",
        &format!("/admin/endpoints/logep/validation-scans/{cid}/$cancel"),
        None,
    )
    .await;
    assert_eq!(
        (s, v["state"].as_str()),
        (StatusCode::OK, Some("cancelled"))
    );
    assert!(!h.service.work_next(&WorkerId::new("w")).await.unwrap());

    // List: newest first.
    let (_, v) = json_call(app, "GET", "/admin/endpoints/logep/validation-scans", None).await;
    let states: Vec<&str> = v["scans"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["state"].as_str().unwrap())
        .collect();
    assert_eq!(states, vec!["cancelled", "completed", "completed"]);

    // Errors.
    let (s, _) = json_call(app, "GET", "/admin/endpoints/nope/validation-scans", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = json_call(
        app,
        "GET",
        "/admin/endpoints/logep/validation-scans/no-such-scan",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = json_call(
        app,
        "POST",
        "/admin/endpoints/logep/validation-scans",
        Some(json!({"resourceTypes": ["not a type"]})),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, _, _) = call(
        app,
        "POST",
        "/admin/endpoints/logep/validation-scans",
        Some(json!({"concurrency": "lots"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    exclusions(&h).await;
}

/// `excludePackageResources` / `excludeAuditEvents`: on by default, counted
/// separately in the scan, its summary and verdict; off-able.
async fn exclusions(h: &Harness) {
    let app = &h.app;
    let id = scan(h, "pkgep").await;
    let (_, v) = json_call(
        app,
        "GET",
        &format!("/admin/endpoints/pkgep/validation-scans/{id}"),
        None,
    )
    .await;
    assert_eq!(v["state"], "completed", "{v}");
    assert_eq!(v["spec"]["excludePackageResources"], true);
    assert_eq!(v["spec"]["excludeAuditEvents"], true);
    // 6 fixtures + 2 package resources planned, AuditEvent left out.
    assert_eq!(v["counters"]["planned"], 8, "{}", v["counters"]);
    assert_eq!(v["counters"]["scanned"], 6);
    assert_eq!(v["counters"]["invalid"], 3);
    assert_eq!(v["percent"], 100);
    assert_eq!(v["skipped"]["packageResources"], 2);
    assert_eq!(v["skipped"]["auditEvents"], 1);
    assert_eq!(
        v["skipped"]["text"],
        "2 package resources skipped, 1 AuditEvent skipped"
    );
    let (_, sum) = json_call(
        app,
        "GET",
        &format!("/admin/endpoints/pkgep/validation-scans/{id}/summary"),
        None,
    )
    .await;
    assert_eq!(sum["totals"]["skippedPackageResources"], 2);
    assert_eq!(sum["totals"]["skippedAuditEvents"], 1);
    assert_eq!(sum["skipped"]["packageResources"], 2);
    let sd = sum["byType"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["resourceType"] == "StructureDefinition")
        .unwrap();
    assert_eq!((sd["skipped"].as_u64(), sd["scanned"].as_u64()), (Some(1), Some(0)));
    let (_, f) = json_call(
        app,
        "GET",
        &format!("/admin/endpoints/pkgep/validation-scans/{id}/failures"),
        None,
    )
    .await;
    assert_eq!(
        failing_ids(&f),
        vec!["Observation/o2", "Patient/bad1", "Patient/bad2"]
    );

    // Both off: everything is validated.
    let (s, v) = json_call(
        app,
        "POST",
        "/admin/endpoints/pkgep/validation-scans",
        Some(json!({"excludePackageResources": false, "excludeAuditEvents": false})),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    drain(h).await;
    let (_, v) = json_call(
        app,
        "GET",
        &format!("/admin/endpoints/pkgep/validation-scans/{id}"),
        None,
    )
    .await;
    assert_eq!(v["counters"]["scanned"], 9, "{}", v["counters"]);
    assert_eq!(v["counters"]["invalid"], 6);
    assert_eq!(v["skipped"]["packageResources"], 0);
    assert_eq!(v["skipped"]["auditEvents"], 0);
}
