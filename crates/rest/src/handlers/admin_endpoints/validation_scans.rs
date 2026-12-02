//! Validation scans of an endpoint's stored resources:
//! `/admin/endpoints/{name}/validation-scans[/…]` (`helios-validation-scan`).
//!
//! | Method & path | |
//! |---|---|
//! | `GET …/validation-scans` | the endpoint's scans (newest first) and the settings a new scan would use |
//! | `POST …/validation-scans` | start a scan (`ScanSpec` JSON, all fields optional) → `202`, `Location` |
//! | `GET …/validation-scans/{id}` | status: state, progress, counters, verdict |
//! | `POST …/validation-scans/{id}/$pause`, `$resume`, `$cancel` | lifecycle |
//! | `GET …/validation-scans/{id}/summary` | totals by type and by issue, the verdict |
//! | `GET …/validation-scans/{id}/failures?type=&code=&_offset=&_count=` | failing resources, paged |
//! | `GET …/validation-scans/{id}/export?format=csv\|ndjson&type=&code=` | download |
//!
//! Reads need the endpoint's viewer role, everything else its admin role
//! (the router's console-role authorizer). Errors are OperationOutcomes.

use axum::{
    Extension, Json,
    body::Bytes,
    extract::{Path, Query},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use helios_endpoints::Actor;
use helios_validation_scan::{
    FailureFilter, ScanError, ScanRecord, ScanService, ScanSpec, ScanState, export,
};
use serde::Deserialize;
use serde_json::{Value, json};

fn outcome(status: StatusCode, code: &str, diagnostics: &str) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/fhir+json")],
        Json(json!({"resourceType": "OperationOutcome", "issue": [
            {"severity": "error", "code": code, "diagnostics": diagnostics}
        ]})),
    )
        .into_response()
}

fn error(e: ScanError) -> Response {
    match e {
        ScanError::NotFound(m) => outcome(
            StatusCode::NOT_FOUND,
            "not-found",
            &format!("{m} not found"),
        ),
        ScanError::Invalid(m) => outcome(StatusCode::UNPROCESSABLE_ENTITY, "invalid", &m),
        ScanError::Conflict(m) => outcome(StatusCode::CONFLICT, "conflict", &m),
        ScanError::Unavailable(m) => outcome(StatusCode::SERVICE_UNAVAILABLE, "transient", &m),
    }
}

#[allow(clippy::result_large_err)] // the error is the ready response
fn service() -> Result<std::sync::Arc<ScanService>, Response> {
    helios_validation_scan::global().ok_or_else(|| {
        outcome(
            StatusCode::SERVICE_UNAVAILABLE,
            "not-supported",
            "validation scans are not enabled on this server (HFS_MANAGER=off)",
        )
    })
}

/// The verdict line of a scan, as the console prints it.
pub fn verdict(s: &ScanRecord) -> Value {
    let c = &s.counters;
    json!({
        "final": s.state == ScanState::Completed,
        "safeToEnforce": s.safe_for_enforce(),
        "invalid": c.invalid,
        "scanned": c.scanned,
        "planned": c.planned,
        "text": format!(
            "{} invalid of {} scanned{}",
            c.invalid,
            c.scanned,
            if s.state == ScanState::Completed { "" } else { " so far" }
        ),
    })
}

/// What a scan left out, as the summary reports it: package-installed
/// resources and `AuditEvent`s, each with its count and whether the option
/// was on.
pub fn skipped(s: &ScanRecord) -> Value {
    let c = &s.counters;
    let plural = |n: u64, one: &str, many: &str| {
        format!("{n} {}", if n == 1 { one } else { many })
    };
    json!({
        "packageResources": c.skipped_package,
        "auditEvents": c.skipped_audit_events,
        "excludePackageResources": s.spec.exclude_package_resources,
        "excludeAuditEvents": s.spec.exclude_audit_events,
        "text": format!(
            "{} skipped, {} skipped",
            plural(c.skipped_package, "package resource", "package resources"),
            plural(c.skipped_audit_events, "AuditEvent", "AuditEvents"),
        ),
    })
}

/// A scan as the API shows it: the record plus `percent`, `verdict` and
/// `links`.
pub fn view(name: &str, s: &ScanRecord) -> Value {
    let mut v = serde_json::to_value(s).unwrap_or(Value::Null);
    let base = format!("/admin/endpoints/{name}/validation-scans/{}", s.id);
    v["percent"] = json!(s.counters.percent());
    v["verdict"] = verdict(s);
    v["skipped"] = skipped(s);
    v["links"] = json!({
        "self": base,
        "summary": format!("{base}/summary"),
        "failures": format!("{base}/failures"),
        "csv": format!("{base}/export?format=csv"),
        "ndjson": format!("{base}/export?format=ndjson"),
    });
    v
}

fn json_ok(status: StatusCode, v: Value) -> Response {
    (status, Json(v)).into_response()
}

/// `GET /admin/endpoints/{name}/validation-scans`
pub async fn list_handler(Path(name): Path<String>) -> Response {
    let svc = match service() {
        Ok(s) => s,
        Err(r) => return r,
    };
    let settings = match svc.settings_preview(&name) {
        Ok(s) => s,
        Err(e) => return error(e),
    };
    match svc.list(&name, 50).await {
        Ok(scans) => json_ok(
            StatusCode::OK,
            json!({
                "endpoint": name,
                "settings": settings,
                "defaults": svc.config().defaults,
                "scans": scans.iter().map(|s| view(&name, s)).collect::<Vec<_>>(),
            }),
        ),
        Err(e) => error(e),
    }
}

/// `POST /admin/endpoints/{name}/validation-scans`
pub async fn start_handler(
    Extension(actor): Extension<Actor>,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    let svc = match service() {
        Ok(s) => s,
        Err(r) => return r,
    };
    let spec: ScanSpec = if body.iter().all(u8::is_ascii_whitespace) {
        ScanSpec::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(s) => s,
            Err(e) => {
                return outcome(
                    StatusCode::BAD_REQUEST,
                    "invalid",
                    &format!("the body is not a scan request: {e}"),
                );
            }
        }
    };
    match svc.start(&name, spec, Some(&actor.subject)).await {
        Ok(s) => {
            let mut r = json_ok(StatusCode::ACCEPTED, view(&name, &s));
            if let Ok(loc) = HeaderValue::from_str(&format!(
                "/admin/endpoints/{name}/validation-scans/{}",
                s.id
            )) {
                r.headers_mut().insert(header::LOCATION, loc);
            }
            r
        }
        Err(e) => error(e),
    }
}

/// `GET /admin/endpoints/{name}/validation-scans/{id}`
pub async fn get_handler(Path((name, id)): Path<(String, String)>) -> Response {
    let svc = match service() {
        Ok(s) => s,
        Err(r) => return r,
    };
    match svc.get_for(&name, &id).await {
        Ok(s) => json_ok(StatusCode::OK, view(&name, &s)),
        Err(e) => error(e),
    }
}

async fn act(name: &str, id: &str, action: &str) -> Response {
    let svc = match service() {
        Ok(s) => s,
        Err(r) => return r,
    };
    let result = match action {
        "pause" => svc.pause(name, id).await,
        "resume" => svc.resume(name, id).await,
        _ => svc.cancel(name, id).await,
    };
    match result {
        Ok(s) => json_ok(StatusCode::OK, view(name, &s)),
        Err(e) => error(e),
    }
}

/// `POST /admin/endpoints/{name}/validation-scans/{id}/$pause`: a queued
/// scan pauses at once, a running one at its next page boundary.
pub async fn pause_handler(Path((name, id)): Path<(String, String)>) -> Response {
    act(&name, &id, "pause").await
}

/// `POST /admin/endpoints/{name}/validation-scans/{id}/$resume`
pub async fn resume_handler(Path((name, id)): Path<(String, String)>) -> Response {
    act(&name, &id, "resume").await
}

/// `POST /admin/endpoints/{name}/validation-scans/{id}/$cancel`
pub async fn cancel_handler(Path((name, id)): Path<(String, String)>) -> Response {
    act(&name, &id, "cancel").await
}

/// `GET /admin/endpoints/{name}/validation-scans/{id}/summary`
pub async fn summary_handler(Path((name, id)): Path<(String, String)>) -> Response {
    let svc = match service() {
        Ok(s) => s,
        Err(r) => return r,
    };
    match svc.get_for(&name, &id).await {
        Ok(s) => {
            let c = &s.counters;
            json_ok(
                StatusCode::OK,
                json!({
                    "id": s.id,
                    "state": s.state,
                    "verdict": verdict(&s),
                    "settings": s.settings,
                    "totals": {
                        "planned": c.planned, "scanned": c.scanned, "valid": c.valid,
                        "invalid": c.invalid, "warningsOnly": c.warnings_only,
                        "unreadable": c.unreadable,
                        "skippedPackageResources": c.skipped_package,
                        "skippedAuditEvents": c.skipped_audit_events,
                    },
                    "skipped": skipped(&s),
                    "byType": c.by_type.iter().map(|(t, n)| json!({
                        "resourceType": t, "planned": n.planned, "scanned": n.scanned,
                        "invalid": n.invalid, "warningsOnly": n.warnings_only,
                        "skipped": n.skipped,
                    })).collect::<Vec<_>>(),
                    "issues": c.issues_sorted(),
                    "issuesUntracked": c.issues_untracked,
                    "failuresRecorded": c.failures_recorded,
                    "failuresDropped": c.failures_dropped,
                }),
            )
        }
        Err(e) => error(e),
    }
}

/// Query of the failure list and export.
#[derive(Debug, Default, Deserialize)]
pub struct FailureQuery {
    /// Resource type.
    #[serde(default, rename = "type")]
    pub resource_type: Option<String>,
    /// Issue code.
    #[serde(default)]
    pub code: Option<String>,
    /// Page offset.
    #[serde(default, rename = "_offset")]
    pub offset: Option<u64>,
    /// Page size (1–1000, default 50).
    #[serde(default, rename = "_count")]
    pub count: Option<u64>,
    /// `csv` (default) or `ndjson`.
    #[serde(default)]
    pub format: Option<String>,
}

impl FailureQuery {
    fn filter(&self) -> FailureFilter {
        let nonempty = |s: &Option<String>| s.clone().filter(|v| !v.trim().is_empty());
        FailureFilter {
            resource_type: nonempty(&self.resource_type),
            code: nonempty(&self.code),
        }
    }
}

/// `GET /admin/endpoints/{name}/validation-scans/{id}/failures`
pub async fn failures_handler(
    Path((name, id)): Path<(String, String)>,
    Query(q): Query<FailureQuery>,
) -> Response {
    let svc = match service() {
        Ok(s) => s,
        Err(r) => return r,
    };
    let (offset, count) = (q.offset.unwrap_or(0), q.count.unwrap_or(50).clamp(1, 1000));
    match svc.failures(&name, &id, &q.filter(), offset, count).await {
        Ok(page) => json_ok(
            StatusCode::OK,
            json!({
                "total": page.total,
                "offset": offset,
                "count": count,
                "items": page.items,
            }),
        ),
        Err(e) => error(e),
    }
}

/// `GET /admin/endpoints/{name}/validation-scans/{id}/export`
pub async fn export_handler(
    Path((name, id)): Path<(String, String)>,
    Query(q): Query<FailureQuery>,
) -> Response {
    let svc = match service() {
        Ok(s) => s,
        Err(r) => return r,
    };
    let (ctype, ext) = match q.format.as_deref().unwrap_or("csv") {
        "csv" => ("text/csv; charset=utf-8", "csv"),
        "ndjson" => ("application/x-ndjson", "ndjson"),
        other => {
            return outcome(
                StatusCode::BAD_REQUEST,
                "invalid",
                &format!("unknown format {other} (csv or ndjson)"),
            );
        }
    };
    match svc.all_failures(&name, &id, &q.filter()).await {
        Ok(rows) => {
            let text = if ext == "csv" {
                export::csv(&rows)
            } else {
                export::ndjson(&rows)
            };
            let disposition = format!("attachment; filename=\"validation-scan-{id}.{ext}\"");
            let mut r = (StatusCode::OK, text).into_response();
            r.headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
            if let Ok(v) = HeaderValue::from_str(&disposition) {
                r.headers_mut().insert(header::CONTENT_DISPOSITION, v);
            }
            r
        }
        Err(e) => error(e),
    }
}
