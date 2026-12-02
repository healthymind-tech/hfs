//! Audit events for server lifecycle transitions.
//!
//! Emits `AuditEvent` records when the server starts up or shuts down,
//! capturing configuration details as entity metadata.
//!
//! The coding follows the IHE BALP / DICOM convention for application
//! activity: `type` = DCM 110100 *Application Activity*, `subtype` = DCM
//! 110120 *Application Start* or 110121 *Application Stop*. The server
//! itself (the source observer) is the agent; it is not the requestor.
//! Startup and shutdown are the only phases; both have a DICOM code.

use crate::fhir_model::AuditEvent;

use crate::balp::{AuditAction, EventCode, event_codes};
use crate::builder::AuditEventBuilder;
use crate::sink::AuditSink;

/// A server lifecycle transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecyclePhase {
    /// The server started (DCM 110120).
    Startup,
    /// The server is shutting down gracefully (DCM 110121).
    Shutdown,
}

impl LifecyclePhase {
    /// The `phase` detail value (and `lifecycle-{phase}` operation).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Startup => "startup",
            Self::Shutdown => "shutdown",
        }
    }

    /// The DICOM application-activity subtype.
    pub fn subtype(self) -> EventCode {
        match self {
            Self::Startup => event_codes::APPLICATION_START,
            Self::Shutdown => event_codes::APPLICATION_STOP,
        }
    }
}

/// Record a server startup audit event.
///
/// Captures the storage backend, FHIR version, and auth/audit status as
/// entity details so that configuration at startup is part of the audit trail.
pub async fn record_startup(
    sink: &dyn AuditSink,
    source_observer: &str,
    details: Vec<(&str, String)>,
) {
    let event = build_lifecycle_event(source_observer, LifecyclePhase::Startup, "0", &details);
    sink.record(event).await;
}

/// Record a server shutdown audit event.
///
/// Should be called during graceful shutdown, before the audit sink is flushed
/// and dropped.
pub async fn record_shutdown(sink: &dyn AuditSink, source_observer: &str) {
    let event = build_lifecycle_event(source_observer, LifecyclePhase::Shutdown, "0", &[]);
    sink.record(event).await;
}

/// The `AuditEvent` of one lifecycle transition.
pub fn build_lifecycle_event(
    source_observer: &str,
    phase: LifecyclePhase,
    outcome: &str,
    details: &[(&str, String)],
) -> AuditEvent {
    let name = phase.as_str();
    let mut builder = AuditEventBuilder::new(source_observer)
        .event_code(event_codes::APPLICATION_ACTIVITY)
        .subtype_code(phase.subtype())
        .action(AuditAction::Execute)
        .outcome(outcome)
        .agent(source_observer, None, false)
        .detail("audit-operation", format!("lifecycle-{name}"))
        .detail("phase", name);

    for (key, value) in details {
        builder = builder.detail(key, value);
    }

    builder.build()
}

#[cfg(test)]
mod tests {
    use super::*;

    use LifecyclePhase::{Shutdown, Startup};

    fn code(c: &crate::fhir_model::Coding) -> (Option<&str>, Option<&str>) {
        (
            c.system.as_ref().and_then(|s| s.value.as_deref()),
            c.code.as_ref().and_then(|c| c.value.as_deref()),
        )
    }

    #[test]
    fn test_lifecycle_events_are_dicom_application_activity() {
        for (phase, sub) in [(Startup, "110120"), (Shutdown, "110121")] {
            let event = build_lifecycle_event("Device/hfs", phase, "0", &[]);
            assert_eq!(
                code(&event.r#type),
                (Some(crate::balp::code_systems::DICOM), Some("110100"))
            );
            let subtypes = event.subtype.as_ref().unwrap();
            assert_eq!(subtypes.len(), 1);
            assert_eq!(
                code(&subtypes[0]),
                (Some(crate::balp::code_systems::DICOM), Some(sub))
            );
            assert!(event.meta.is_none(), "no BALP profile claimed");
            let v = serde_json::to_value(&event).unwrap();
            assert_eq!(v["action"], "E");
            assert_eq!(
                v["agent"],
                serde_json::json!([{"who": {"reference": "Device/hfs"}, "requestor": false}])
            );
        }
    }

    #[test]
    fn test_startup_event_has_phase_detail() {
        let event = build_lifecycle_event("Device/hfs", Startup, "0", &[]);
        let details = event.entity.as_ref().unwrap()[0].detail.as_ref().unwrap();
        assert_eq!(details[0].r#type.value.as_deref(), Some("audit-operation"));
        assert_eq!(
            details[0].value.as_ref().and_then(|v| match v {
                crate::fhir_model::AuditEventEntityDetailValue::String(s) => s.value.as_deref(),
                _ => None,
            }),
            Some("lifecycle-startup")
        );
        assert_eq!(details[1].r#type.value.as_deref(), Some("phase"));
    }

    #[test]
    fn test_startup_event_carries_config_details() {
        let details = vec![
            ("storage-backend", "sqlite".to_string()),
            ("fhir-version", "R4".to_string()),
            ("auth-enabled", "true".to_string()),
        ];
        let event = build_lifecycle_event("Device/hfs", Startup, "0", &details);
        let entity_details = event.entity.as_ref().unwrap()[0].detail.as_ref().unwrap();
        // audit-operation + phase + 3 config details
        assert_eq!(entity_details.len(), 5);
        assert_eq!(
            entity_details[2].r#type.value.as_deref(),
            Some("storage-backend")
        );
        assert_eq!(
            entity_details[3].r#type.value.as_deref(),
            Some("fhir-version")
        );
        assert_eq!(
            entity_details[4].r#type.value.as_deref(),
            Some("auth-enabled")
        );
    }

    #[test]
    fn test_shutdown_event_has_phase() {
        let event = build_lifecycle_event("Device/hfs", Shutdown, "0", &[]);
        let details = event.entity.as_ref().unwrap()[0].detail.as_ref().unwrap();
        assert_eq!(details[0].r#type.value.as_deref(), Some("audit-operation"));
        assert_eq!(
            details[0].value.as_ref().and_then(|v| match v {
                crate::fhir_model::AuditEventEntityDetailValue::String(s) => s.value.as_deref(),
                _ => None,
            }),
            Some("lifecycle-shutdown")
        );
        assert_eq!(details[1].r#type.value.as_deref(), Some("phase"));
    }

    #[tokio::test]
    async fn test_record_startup_completes() {
        let sink = crate::sinks::NullSink;
        record_startup(&sink, "Device/hfs", vec![("backend", "sqlite".to_string())]).await;
    }

    #[tokio::test]
    async fn test_record_shutdown_completes() {
        let sink = crate::sinks::NullSink;
        record_shutdown(&sink, "Device/hfs").await;
    }
}
