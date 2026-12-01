//! The server side of validation scans (`helios-validation-scan`): the
//! [`ScanEngine`] over this server's storage and validation service.
//!
//! * Resources come from the bulk-export reader ([`ExportDataProvider`]):
//!   current (non-deleted) resources of one type, keyset-paged by
//!   `(last_updated, id)`, bounded by the scan's snapshot time.
//! * Each resource is validated on the validation thread pool, inside the
//!   endpoint's scope, by [`ValidationService::validate_as_enforce`] — the
//!   same code path, terminology provider, stored profiles and required
//!   profiles an `enforce` write to that endpoint uses.
//!
//! [`install`] hands the engine to the process-global scan service (the
//! server installs one with `HFS_MANAGER=on`), which starts its workers.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use helios_endpoints::{Endpoint, ResolvedEndpoint};
use helios_fhir::FhirVersion;
use helios_persistence::core::{ExportDataProvider, ExportRequest};
use helios_persistence::tenant::{TenantContext, TenantId, TenantPermissions};
use helios_validation_scan::{ScanEngine, ScanIssue, ScanItem, ScanPage};
use serde_json::Value;

use crate::validation::{ValidationService, to_outcome_issue};

/// The engine over `S`.
pub struct RestScanEngine<S> {
    storage: Arc<S>,
    validation: Arc<ValidationService>,
    default_version: FhirVersion,
}

impl<S> RestScanEngine<S> {
    /// Over the server's storage and validation service.
    pub fn new(
        storage: Arc<S>,
        validation: Arc<ValidationService>,
        default_version: FhirVersion,
    ) -> Self {
        Self {
            storage,
            validation,
            default_version,
        }
    }
}

/// Installs the engine into the process-global scan service, if the server
/// installed one; `false` otherwise (or when one was installed already).
pub fn install<S>(
    storage: Arc<S>,
    validation: Arc<ValidationService>,
    default_version: FhirVersion,
) -> bool
where
    S: ExportDataProvider + Send + Sync + 'static,
{
    match helios_validation_scan::global() {
        Some(service) => service.set_engine(Arc::new(RestScanEngine::new(
            storage,
            validation,
            default_version,
        ))),
        None => false,
    }
}

fn tenant(endpoint: &Endpoint) -> TenantContext {
    TenantContext::new(
        TenantId::new(endpoint.tenant_id()),
        TenantPermissions::full_access(),
    )
}

fn request(types: &[String], until: DateTime<Utc>) -> ExportRequest {
    let mut r = ExportRequest::system();
    r.resource_types = types.to_vec();
    r.until = Some(until);
    r
}

/// The scan's view of one stored NDJSON line.
fn item(line: &str, index: usize) -> ScanItem {
    match serde_json::from_str::<Value>(line) {
        Ok(v) => ScanItem {
            id: v
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            version_id: v
                .pointer("/meta/versionId")
                .and_then(Value::as_str)
                .map(str::to_string),
            resource: Some(v),
        },
        Err(_) => ScanItem {
            id: format!("unreadable-{index}"),
            version_id: None,
            resource: None,
        },
    }
}

#[async_trait]
impl<S> ScanEngine for RestScanEngine<S>
where
    S: ExportDataProvider + Send + Sync + 'static,
{
    fn settings(&self, endpoint: &Endpoint) -> Value {
        self.validation.scan_settings(endpoint)
    }

    async fn plan(
        &self,
        endpoint: &Endpoint,
        requested: &[String],
        until: DateTime<Utc>,
    ) -> Result<Vec<(String, u64)>, String> {
        let t = tenant(endpoint);
        let req = request(requested, until);
        let types = self
            .storage
            .list_export_types(&t, &req)
            .await
            .map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(types.len());
        for rt in types {
            let n = self
                .storage
                .count_export_resources(&t, &req, &rt)
                .await
                .map_err(|e| e.to_string())?;
            if n > 0 {
                out.push((rt, n));
            }
        }
        Ok(out)
    }

    async fn page(
        &self,
        endpoint: &Endpoint,
        resource_type: &str,
        cursor: Option<&str>,
        until: DateTime<Utc>,
        limit: u32,
    ) -> Result<ScanPage, String> {
        let batch = self
            .storage
            .fetch_export_batch(
                &tenant(endpoint),
                &request(&[], until),
                resource_type,
                cursor,
                limit,
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok(ScanPage {
            items: batch
                .lines
                .iter()
                .enumerate()
                .map(|(i, l)| item(l, i))
                .collect(),
            next: if batch.is_last {
                None
            } else {
                batch.next_cursor
            },
        })
    }

    async fn validate(
        &self,
        endpoint: Arc<Endpoint>,
        resource_type: &str,
        resource: Value,
    ) -> Vec<ScanIssue> {
        let version = crate::endpoint::fhir_version_of(endpoint.spec.fhir_version)
            .unwrap_or(self.default_version);
        let resolved = ResolvedEndpoint {
            prefix: endpoint.prefix(),
            remaining_path: format!("/{resource_type}"),
            original_path: format!("{}/{resource_type}", endpoint.prefix()),
            epoch: 0,
            endpoint: Arc::clone(&endpoint),
        };
        let service = Arc::clone(&self.validation);
        let tenant = endpoint.tenant_id().to_string();
        let rt = resource_type.to_string();
        let work = async move {
            crate::endpoint::scope(resolved, async {
                service
                    .validate_as_enforce(&tenant, version, &rt, &resource)
                    .await
            })
            .await
        };
        match crate::validation_pool::run(work).await {
            Some(errors) => errors
                .iter()
                .map(|e| {
                    let i = to_outcome_issue(e);
                    ScanIssue::new(
                        i.severity.as_str(),
                        i.code.as_str(),
                        i.expression.unwrap_or_else(|| resource_type.to_string()),
                        &i.details,
                    )
                })
                .collect(),
            None => vec![ScanIssue::new(
                "error",
                "exception",
                resource_type,
                "the validator failed on this resource",
            )],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn items_from_lines() {
        let i = item(
            r#"{"resourceType":"Patient","id":"p1","meta":{"versionId":"3"}}"#,
            0,
        );
        assert_eq!(i.id, "p1");
        assert_eq!(i.version_id.as_deref(), Some("3"));
        assert!(i.resource.is_some());
        let bad = item("{not json", 4);
        assert_eq!(bad.id, "unreadable-4");
        assert!(bad.resource.is_none());
    }
}
