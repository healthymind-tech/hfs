//! Every kind of `AuditEvent` the server writes must pass validation as an
//! enforce-mode write would judge it: the real validator
//! (`helios-fhir-validator`, through the REST layer's `ValidationService`
//! with the default `HFS_VALIDATION_*` posture: constraints, embedded core
//! terminology, meta.profile, best practice), zero errors.
//!
//! A production scan once found 438 server-written events failing: the
//! lifecycle events coded `audit-event-type#object` (no such code) and the
//! package manager's `agent.who.reference = "hfs-package-manager"` (not a
//! reference). The last test keeps those historical shapes failing, so the
//! check here is known to be able to see them.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use helios_audit::correlation::build_entry_event;
use helios_audit::lifecycle::{LifecyclePhase, build_lifecycle_event};
use helios_audit::{
    AuditAction, AuditCorrelation, AuditEvent, AuditEventBuilder, AuditSink, AuditUser,
    BundleAuditEntry, RequestParties, RestEventSpec, RetentionConfig, build_rest_events,
};
use helios_fhir::FhirVersion;
use helios_persistence::audit_store::retention::{RetentionReport, retention_event};
use helios_persistence::core::bulk_export::ExportLevel;
use helios_rest::config::ValidationConfig;
use helios_rest::handlers::admin_endpoints::audit::{AdminAudit, AdminEvent, PurgeEvent};
use helios_rest::packages::manager::package_audit_event;
use helios_rest::validation::ValidationService;
use serde_json::Value;

#[derive(Default, Clone)]
struct CollectorSink {
    events: Arc<Mutex<Vec<AuditEvent>>>,
}

#[async_trait]
impl AuditSink for CollectorSink {
    async fn record(&self, event: AuditEvent) {
        self.events.lock().unwrap().push(event);
    }
    async fn flush(&self) {}
    fn name(&self) -> &str {
        "collector"
    }
}

impl CollectorSink {
    fn take(&self) -> Vec<AuditEvent> {
        std::mem::take(&mut *self.events.lock().unwrap())
    }
}

fn validator() -> ValidationService {
    ValidationService::from_config(&ValidationConfig::default(), None, FhirVersion::R4)
}

/// Error-severity issues of `event`, as `path: message` lines.
async fn errors(svc: &ValidationService, event: &Value) -> Vec<String> {
    svc.validate_resource(FhirVersion::R4, event, Vec::new(), None)
        .await
        .into_iter()
        .filter(|e| e.severity == helios_fhir_validator::Severity::Error)
        .map(|e| format!("{}: {}", e.path, e.message))
        .collect()
}

/// The event as a sink stores it (the typed model serialises without
/// `resourceType`; every sink and the storage layer add it).
fn stored(e: &AuditEvent) -> Value {
    let mut v = serde_json::to_value(e).unwrap();
    v["resourceType"] = Value::from("AuditEvent");
    v
}

/// Every kind the server produces, labelled.
async fn every_kind() -> Vec<(String, Value)> {
    let observer = "Device/hfs";
    let mut out: Vec<(String, AuditEvent)> = Vec::new();

    // Server lifecycle (helios-audit; hfs and hts main).
    out.push((
        "lifecycle startup".into(),
        build_lifecycle_event(
            observer,
            LifecyclePhase::Startup,
            "0",
            &[
                ("storage-backend", "postgres".to_string()),
                ("fhir-version", "R4".to_string()),
            ],
        ),
    ));
    out.push((
        "lifecycle shutdown".into(),
        build_lifecycle_event(observer, LifecyclePhase::Shutdown, "0", &[]),
    ));

    // IG package manager: server-initiated and user-requested.
    for (label, action, outcome, who) in [
        ("package install (system)", AuditAction::Create, "0", None),
        (
            "package install (user)",
            AuditAction::Create,
            "4",
            Some("admin"),
        ),
        (
            "package uninstall (subject)",
            AuditAction::Delete,
            "8",
            Some("937f5c4f-1b2c-4d5e-8f90-123456789abc"),
        ),
        (
            "package upgrade (console user)",
            AuditAction::Delete,
            "0",
            Some("local:alice"),
        ),
    ] {
        out.push((
            label.into(),
            package_audit_event(
                observer,
                "default",
                action,
                outcome,
                "Installed FHIR package hl7.terminology.r4#7.0.0".into(),
                "hl7.terminology.r4#7.0.0",
                who,
            ),
        ));
    }

    // Persistence-layer operations.
    let sink = CollectorSink::default();
    helios_persistence::core::bulk_export::audit::record_export_event(
        &sink,
        observer,
        Some("client-a"),
        Some("default"),
        "job-1",
        "kickoff",
        &ExportLevel::System,
        &["Patient".to_string()],
        "0",
        None,
    )
    .await;
    helios_persistence::core::bulk_submit::audit::record_submit_event(
        &sink,
        observer,
        Some("client-a"),
        Some("default"),
        &helios_persistence::core::bulk_submit::SubmissionId::new("client-a", "sub-1"),
        "complete",
        "0",
        None,
    )
    .await;
    helios_persistence::core::storage::audit::record_purge_event(
        &sink,
        observer,
        Some("admin"),
        Some("default"),
        "Patient",
        Some("p1"),
        1,
        Some("Patient/p1"),
        "0",
        None,
    )
    .await;
    helios_persistence::core::storage::audit::record_purge_event(
        &sink,
        observer,
        None,
        None,
        "Observation",
        None,
        12,
        None,
        "8",
        Some("backend failed"),
    )
    .await;
    helios_persistence::search::reindex::audit::record_reindex_event(
        &sink,
        observer,
        Some("admin"),
        Some("default"),
        "reindex-1",
        "complete",
        &["Patient".to_string()],
        500,
        "0",
    )
    .await;
    for (i, e) in sink.take().into_iter().enumerate() {
        out.push((format!("persistence operation #{i}"), e));
    }
    out.push((
        "audit retention purge".into(),
        retention_event(
            observer,
            &RetentionConfig {
                days: Some(90),
                ..Default::default()
            },
            &RetentionReport {
                purged: 42,
                archive: None,
            },
            "0",
            None,
        ),
    ));

    // Endpoint administration (admin API and console).
    let sink = CollectorSink::default();
    let admin = AdminAudit::new(Some(Arc::new(sink.clone())), observer, "default");
    for actor in [
        helios_endpoints::Actor::bootstrap(),
        helios_endpoints::Actor {
            subject: "oidc:https://idp.example|937f5c4f".into(),
            display: Some("Alice".into()),
            via: "console-session".into(),
        },
    ] {
        admin
            .record(
                &actor,
                AdminEvent {
                    action: AuditAction::Update,
                    outcome: "0",
                    endpoint: Some("default"),
                    description: "endpoint updated".into(),
                    details: vec![("field", "validation".into())],
                },
            )
            .await;
    }
    // Endpoint data purge (delete with data, leftover purge): ISO destroy.
    for (outcome, endpoint) in [("0", Some("default1")), ("8", None)] {
        admin
            .record_purge(
                &helios_endpoints::Actor {
                    subject: "oidc:https://idp.example|937f5c4f".into(),
                    display: Some("Alice".into()),
                    via: "console-session".into(),
                },
                PurgeEvent {
                    outcome,
                    endpoint,
                    tenant: "default1",
                    removed: 5555,
                    description: "purged leftover data of deleted endpoint default1".into(),
                },
            )
            .await;
    }
    for (i, e) in sink.take().into_iter().enumerate() {
        out.push((format!("endpoint admin #{i}"), e));
    }

    // Authorization denial (rest middleware/auth.rs shape).
    out.push((
        "auth denial".into(),
        AuditEventBuilder::new(observer)
            .action(AuditAction::Execute)
            .outcome("8")
            .outcome_desc("Forbidden")
            .agent("937f5c4f-1b2c-4d5e-8f90-123456789abc", None, true)
            .build(),
    ));

    // Bundle entries.
    let correlation = AuditCorrelation::new("transaction");
    out.push((
        "bundle entry".into(),
        build_entry_event(
            &correlation,
            observer,
            0,
            &BundleAuditEntry {
                method: "POST".into(),
                resource_type: Some("Patient".into()),
                resource_id: Some("p1".into()),
                status: 201,
                patient_ref: Some("Patient/p1".into()),
            },
            Some("client-a"),
        ),
    ));

    // REST interactions (audit middleware).
    let parties = RequestParties {
        client_address: Some("10.0.0.7".into()),
        user: Some(AuditUser {
            subject: "u1".into(),
            issuer: Some("https://idp.example".into()),
            name: Some("Dr. Wang".into()),
            fhir_user: Some("Practitioner/pr1".into()),
            client_id: Some("ehr-app".into()),
        }),
        server_observer: observer.into(),
        server_address: "https://fhir.example/fhir".into(),
        site: Some("fhir.example".into()),
        request_id: Some("req-1".into()),
    };
    for (method, path, query, status) in [
        ("GET", "/Patient/p1", None, 200),
        ("GET", "/Observation", Some("patient=p1"), 200),
        ("POST", "/Patient", None, 201),
        ("DELETE", "/Patient/p1", None, 204),
        ("POST", "/$export", None, 202),
    ] {
        let mut spec =
            RestEventSpec::from_request(method, path, query, None, "https://fhir.example/fhir");
        spec.status = status;
        for (i, e) in build_rest_events(&spec, &parties).into_iter().enumerate() {
            out.push((format!("rest {method} {path} #{i}"), e));
        }
    }

    out.into_iter().map(|(l, e)| (l, stored(&e))).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn every_server_written_audit_event_is_valid() {
    let svc = validator();
    let mut failed = Vec::new();
    let kinds = every_kind().await;
    assert!(kinds.len() >= 20, "{} kinds", kinds.len());
    for (label, event) in &kinds {
        let errs = errors(&svc, event).await;
        if !errs.is_empty() {
            failed.push(format!("{label}: {errs:?}\n  {event}"));
        }
    }
    assert!(
        failed.is_empty(),
        "invalid AuditEvents:\n{}",
        failed.join("\n")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn no_event_puts_a_bare_string_in_a_reference() {
    for (label, event) in every_kind().await {
        let mut refs = Vec::new();
        for a in event["agent"].as_array().into_iter().flatten() {
            refs.extend(a["who"]["reference"].as_str());
        }
        refs.extend(event["source"]["observer"]["reference"].as_str());
        for r in refs {
            assert!(
                r.contains('/') || r.starts_with("urn:"),
                "{label}: bare reference {r:?}"
            );
        }
        assert_ne!(event["type"]["code"], "object", "{label}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn package_and_lifecycle_shapes() {
    let pkg = |who| {
        serde_json::to_value(package_audit_event(
            "Device/hfs",
            "default",
            AuditAction::Create,
            "0",
            "Installed".into(),
            "p#1",
            who,
        ))
        .unwrap()
    };
    let system = pkg(None);
    assert_eq!(
        system["agent"],
        serde_json::json!([{
            "who": {"reference": "Device/hfs-package-manager"},
            "name": "HFS package manager",
            "requestor": false,
        }])
    );
    let user = pkg(Some("admin"));
    assert_eq!(
        user["agent"][0]["who"],
        serde_json::json!({"identifier": {"value": "admin"}})
    );
    assert_eq!(user["agent"][0]["requestor"], true);
    assert_eq!(
        user["agent"][1]["who"]["reference"],
        "Device/hfs-package-manager"
    );
    assert!(user.get("meta").is_none(), "no BALP REST profile claimed");
    assert_eq!(user["type"]["code"], "110100");

    let start = serde_json::to_value(build_lifecycle_event(
        "Device/hfs",
        LifecyclePhase::Startup,
        "0",
        &[],
    ))
    .unwrap();
    assert_eq!(start["type"]["code"], "110100");
    assert_eq!(start["subtype"][0]["code"], "110120");
    let stop = serde_json::to_value(build_lifecycle_event(
        "Device/hfs",
        LifecyclePhase::Shutdown,
        "0",
        &[],
    ))
    .unwrap();
    assert_eq!(stop["subtype"][0]["code"], "110121");
}

/// The shapes stored before this fix still fail (they are immutable audit
/// records and stay as they are), proving the validator here sees both
/// defects.
#[tokio::test(flavor = "multi_thread")]
async fn historical_shapes_are_still_detected() {
    let svc = validator();
    let old_lifecycle: Value = serde_json::json!({
        "resourceType": "AuditEvent",
        "type": {"code": "object", "system": "http://terminology.hl7.org/CodeSystem/audit-event-type"},
        "agent": [{"requestor": true}],
        "action": "E",
        "entity": [{"detail": [{"type": "phase", "valueString": "shutdown"}]}],
        "source": {"observer": {"reference": "Device/hfs-prod"}},
        "outcome": "0",
        "subtype": [{"code": "operation", "system": "http://hl7.org/fhir/restful-interaction"}],
        "recorded": "2026-11-26T09:59:42.448Z"
    });
    let errs = errors(&svc, &old_lifecycle).await;
    assert!(
        errs.iter().any(|e| e.contains("object")),
        "object code not flagged: {errs:?}"
    );
    let old_package: Value = serde_json::json!({
        "resourceType": "AuditEvent",
        "type": {"code": "110100", "system": "http://dicom.nema.org/resources/ontology/DCM"},
        "agent": [{"who": {"reference": "hfs-package-manager"}, "requestor": false}],
        "action": "C",
        "source": {"observer": {"reference": "Device/hfs"}},
        "outcome": "0",
        "recorded": "2026-10-14T21:03:18.982Z"
    });
    let errs = errors(&svc, &old_package).await;
    assert!(
        errs.iter().any(|e| e.contains("not a valid reference")),
        "bare reference not flagged: {errs:?}"
    );
}
