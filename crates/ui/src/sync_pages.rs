//! Sync console pages (FHIR server manager P6, design §10.1/§10.3):
//! `/ui/sync` (job list), `/ui/sync/new` (create form), `/ui/sync/{job}`
//! (definition, run history, Run / Cancel / Retry / Delete) and
//! `/ui/sync/runs/{run}` (live counters polled by htmx every 2 s while the
//! run is active, log tail, conflicts with overwrite / keep actions).
//!
//! Server-rendered over [`helios_sync::SyncService`] (no self-calls). Reads
//! are viewer pages; every POST here is a write and therefore behind the
//! console's administrator guard (`admin_login::protects` refuses
//! non-read-only `/ui` requests without a session). Credentials typed into
//! the form go straight into the service's sealing path and are never
//! rendered back.

use helios_ui_chrome::ds::Opt;
use std::collections::HashMap;
use std::sync::Arc;

use askama::Template;
use axum::{
    Extension, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use helios_endpoints::sync::{
    LogLevel, SyncConflict, SyncJob, SyncLogLine, SyncPeer, SyncRun, SyncRunState, SyncTrigger,
};
use helios_sync::{SyncError, SyncService};
use serde_json::{Value, json};

use crate::i18n::{I18n, RequestLocale};
use crate::{RequestTenant, RequestVersion, WebState, current_status, render};

/// The sync pages (merged into the console router).
pub(crate) fn routes() -> Router<WebState> {
    crate::manager::nav::register(
        crate::manager::nav::NavItem::new(
            crate::manager::nav::NavSection::Server,
            "sync",
            "sync-title",
            "/ui/sync",
        )
        .icon("sync")
        .order(10),
    );
    Router::new()
        .route("/ui/sync", get(list_page))
        .route("/ui/sync/new", get(new_page).post(create))
        .route("/ui/sync/runs/{run}", get(run_page))
        .route("/ui/sync/runs/{run}/status", get(run_status))
        .route(
            "/ui/sync/runs/{run}/conflicts/{rtype}/{rid}/{action}",
            post(resolve),
        )
        .route("/ui/sync/{job}", get(job_page))
        .route("/ui/sync/{job}/{action}", post(job_action))
}

fn service() -> Option<Arc<SyncService>> {
    helios_sync::global()
}

/// One job row of the list.
pub(crate) struct JobRow {
    pub id: String,
    pub name: String,
    pub source: String,
    pub target: String,
    pub trigger: String,
    pub enabled: bool,
    /// Raw run state (`succeeded`, …; `never` before the first run): picks
    /// the badge tone. `state` is its localized label.
    pub state_key: String,
    pub state: String,
    pub progress: String,
    pub percent: Option<u8>,
    pub run_id: String,
    pub next_run: String,
}

/// Pill tone and icon of a run state (P5 `pill_raw`).
fn state_look(state: &str) -> (&'static str, &'static str) {
    match state {
        "succeeded" => ("ok", "check-circle"),
        "failed" => ("danger", "alert"),
        "running" => ("info", "activity"),
        "queued" => ("accent", "history"),
        "cancelled" => ("muted", "stop-circle"),
        _ => ("muted", "info"),
    }
}

impl JobRow {
    /// The last run is still going: only then a progress bar (G2-29).
    pub fn active(&self) -> bool {
        matches!(self.state_key.as_str(), "running" | "queued")
    }
    /// The short id, a muted second line (G1-16, G5-26).
    pub fn short_id(&self) -> String {
        self.id.chars().take(8).collect()
    }
    pub fn tone(&self) -> &'static str {
        state_look(&self.state_key).0
    }
    pub fn icon(&self) -> &'static str {
        state_look(&self.state_key).1
    }
}

/// Progress percent: estimated when known, full when succeeded,
/// indeterminate (`None`) while active without an estimate.
fn run_percent(r: &SyncRun) -> Option<u8> {
    let p = &r.progress;
    match r.state {
        SyncRunState::Succeeded => Some(100),
        SyncRunState::Failed | SyncRunState::Cancelled => Some(0),
        _ => p
            .estimated_total
            .filter(|t| *t > 0)
            .map(|t| ((p.read * 100 / t).min(100)) as u8),
    }
}

/// A peer as the tables show it: the endpoint's name (the column header and
/// the arrow say the rest) or the external server's base URL (audit G1-16).
fn peer_label(p: &SyncPeer) -> String {
    match p {
        SyncPeer::Endpoint { name } => name.clone(),
        SyncPeer::External(x) => x.base_url.clone(),
    }
}

fn trigger_label(i18n: &I18n, t: &SyncTrigger) -> String {
    match t {
        SyncTrigger::Manual => i18n.t("sync-trigger-manual"),
        SyncTrigger::Interval { every_secs } => {
            i18n.t_arg("sync-trigger-every", "secs", i18n.num(*every_secs))
        }
        SyncTrigger::Continuous { poll_secs } => {
            i18n.t_arg("sync-trigger-continuous", "secs", i18n.num(*poll_secs))
        }
        SyncTrigger::Subscription {
            fallback_poll_secs, ..
        } => i18n.t_arg(
            "sync-trigger-subscription",
            "secs",
            i18n.num(*fallback_poll_secs),
        ),
    }
}

/// The localized label of a raw state key (`state_label`'s value or `never`).
fn state_text(i18n: &I18n, key: &str) -> String {
    i18n.t(&format!("sync-state-{key}"))
}

fn reason_key(r: &helios_endpoints::sync::RunReason) -> String {
    format!("{r:?}").to_lowercase()
}

fn state_label(s: SyncRunState) -> &'static str {
    match s {
        SyncRunState::Queued => "queued",
        SyncRunState::Running => "running",
        SyncRunState::Succeeded => "succeeded",
        SyncRunState::Failed => "failed",
        SyncRunState::Cancelled => "cancelled",
    }
}

/// The run's counters in display order (keys of `sync-counter-*`).
fn counters(r: &SyncRun) -> Vec<(&'static str, u64)> {
    let p = &r.progress;
    vec![
        ("read", p.read),
        ("created", p.created),
        ("updated", p.updated),
        ("deleted", p.deleted),
        ("skipped", p.skipped),
        ("conflicts", p.conflicts),
        ("failed", p.failed),
    ]
}

/// "93,838 read · 93,838 created · …": zero counters after `read` are left
/// out so the line stays short; numbers are locale-formatted (G1-16, G1-17).
fn progress_label(i18n: &I18n, r: &SyncRun) -> String {
    counters(r)
        .into_iter()
        .enumerate()
        .filter(|(i, (_, n))| *i == 0 || *n > 0)
        .map(|(_, (k, n))| i18n.t_arg(&format!("sync-count-{k}"), "n", i18n.num(n)))
        .collect::<Vec<_>>()
        .join("\u{a0}·\u{a0}")
}

fn job_row(i18n: &I18n, job: &SyncJob, last: Option<&SyncRun>) -> JobRow {
    let state_key = last.map(|r| state_label(r.state)).unwrap_or("never");
    JobRow {
        id: job.id.clone(),
        name: job.spec.name.clone(),
        source: peer_label(&job.spec.source),
        target: peer_label(&job.spec.target),
        trigger: trigger_label(i18n, &job.spec.trigger),
        enabled: job.spec.enabled,
        state_key: state_key.to_string(),
        state: state_text(i18n, state_key),
        progress: last.map(|r| progress_label(i18n, r)).unwrap_or_default(),
        percent: last.and_then(run_percent),
        run_id: last.map(|r| r.id.clone()).unwrap_or_default(),
        next_run: job
            .next_run_at
            .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
            .unwrap_or_default(),
    }
}

#[derive(Template)]
#[template(path = "pages/sync-jobs.html")]
pub(crate) struct SyncJobsPage {
    pub status: crate::Status,
    pub i18n: I18n,
    pub active_page: &'static str,
    pub available: bool,
    pub rows: Vec<JobRow>,
    pub error: Option<String>,
}

async fn list_page(
    State(state): State<WebState>,
    locale: RequestLocale,
    rv: RequestVersion,
    rt: RequestTenant,
) -> Response {
    let i18n = I18n::new(locale);
    let mut page = SyncJobsPage {
        status: current_status(&state, rv.0, &rt),
        i18n,
        active_page: "sync",
        available: false,
        rows: vec![],
        error: None,
    };
    if let Some(s) = service() {
        page.available = true;
        match s.list().await {
            Ok(list) => {
                for item in list {
                    if let Ok(job) = serde_json::from_value::<SyncJob>(item.job.clone())
                        .or_else(|_| redacted_to_job(&item.job))
                    {
                        page.rows
                            .push(job_row(&page.i18n, &job, item.last_run.as_ref()));
                    }
                }
            }
            Err(e) => page.error = Some(e.to_string()),
        }
    }
    render(page)
}

/// The installed sync service's jobs as the manager pages show them — the
/// endpoint home and Sync tab fall back to these when the manager backend
/// has no sync store of its own (production's admin-API backend), which
/// made them say "Sync jobs are not enabled on this server" while
/// `/ui/sync` listed jobs.
pub(crate) async fn service_job_views() -> Option<Vec<crate::manager::SyncJobView>> {
    let s = service()?;
    let list = s.list().await.ok()?;
    Some(
        list.into_iter()
            .filter_map(|item| {
                let job = serde_json::from_value::<SyncJob>(item.job.clone())
                    .or_else(|_| redacted_to_job(&item.job))
                    .ok()?;
                Some(crate::manager::SyncJobView {
                    job,
                    last_run: item.last_run,
                })
            })
            .collect(),
    )
}

/// Whether the sync service (P6) is installed in this process.
pub(crate) fn service_available() -> bool {
    service().is_some()
}

/// A redacted job (secrets as `{"set": true}`) reshaped so it parses back
/// into a [`SyncJob`] for display (secret fields replaced by a dummy
/// envelope that is never shown).
fn redacted_to_job(v: &Value) -> Result<SyncJob, serde_json::Error> {
    fn fill(v: &mut Value) {
        match v {
            Value::Object(m) if m.len() == 1 && m.get("set") == Some(&Value::Bool(true)) => {
                *v = Value::String("hmsec:v1:x:AAAAAAAAAAAAAAAA:AA".into());
            }
            Value::Object(m) => m.values_mut().for_each(fill),
            Value::Array(a) => a.iter_mut().for_each(fill),
            _ => {}
        }
    }
    let mut c = v.clone();
    fill(&mut c);
    serde_json::from_value(c)
}

/// An endpoint option of the form.
pub(crate) struct EndpointOption {
    pub name: String,
    pub label: String,
}

#[derive(Template)]
#[template(path = "pages/sync-new.html")]
pub(crate) struct SyncNewPage {
    pub status: crate::Status,
    pub i18n: I18n,
    pub active_page: &'static str,
    pub available: bool,
    pub endpoints: Vec<EndpointOption>,
    pub errors: Vec<String>,
    pub form: HashMap<String, String>,
}

impl SyncNewPage {
    /// A form value (empty when absent).
    pub fn v(&self, key: &str) -> &str {
        self.form.get(key).map(String::as_str).unwrap_or("")
    }

    /// Whether a select / radio value is chosen (`default` when absent).
    pub fn is(&self, key: &str, value: &str, default: &str) -> bool {
        self.form.get(key).map(String::as_str).unwrap_or(default) == value
    }

    /// `{side}_{field}` value.
    pub fn fv(&self, side: &str, field: &str) -> &str {
        self.v(&format!("{side}_{field}"))
    }

    /// Localized fieldset title of a side.
    pub fn side_title(&self, side: &str) -> String {
        if side == "source" {
            self.i18n.t("sync-source")
        } else {
            self.i18n.t("sync-target")
        }
    }

    /// `{side}_{field}` as a form field name.
    pub fn side_field(&self, side: &str, field: &str) -> String {
        format!("{side}_{field}")
    }

    /// A value with a default when absent / empty.
    pub fn v_or<'a>(&'a self, key: &str, default: &'a str) -> &'a str {
        match self.v(key) {
            "" => default,
            v => v,
        }
    }

    /// A checkbox: `default` on a fresh form, else whether it was sent.
    pub fn checked_or(&self, key: &str, default: bool) -> bool {
        // A fresh form (possibly with `?source=` preselected) has no name.
        if !self.form.contains_key("name") {
            default
        } else {
            self.v(key) == "on"
        }
    }
}

impl SyncNewPage {
    fn opts(&self, key: &str, items: &[(&str, &str)], default: &str) -> Vec<Opt> {
        items
            .iter()
            .map(|(v, k)| Opt::new(*v, self.i18n.t(k)).selected(self.is(key, v, default)))
            .collect()
    }

    /// "Source → Target", the peers card's title.
    pub fn peers_title(&self) -> String {
        format!(
            "{} → {}",
            self.i18n.t("sync-source"),
            self.i18n.t("sync-target")
        )
    }

    /// Endpoint / External (G1-21: two cards, not a select).
    pub fn kind_options(&self, side: &str) -> Vec<Opt> {
        self.opts(
            &format!("{side}_kind"),
            &[
                ("endpoint", "sync-peer-endpoint"),
                ("external", "sync-peer-external"),
            ],
            "endpoint",
        )
    }

    /// The endpoints; the target starts on "Choose an endpoint…", never on
    /// a same-endpoint copy (G1-21).
    pub fn endpoint_opts(&self, side: &str) -> Vec<Opt> {
        let chosen = self.fv(side, "endpoint");
        let mut out = Vec::new();
        if side == "target" {
            out.push(Opt::new("", self.i18n.t("sync-choose-endpoint")).selected(chosen.is_empty()));
        }
        out.extend(
            self.endpoints
                .iter()
                .map(|e| Opt::new(e.name.clone(), e.label.clone()).selected(e.name == chosen)),
        );
        out
    }

    pub fn auth_options(&self, side: &str) -> Vec<Opt> {
        self.opts(
            &format!("{side}_auth"),
            &[
                ("none", "sync-auth-opt-none"),
                ("bearer", "sync-auth-opt-bearer"),
                ("basic", "sync-auth-opt-basic"),
                ("client-credentials", "sync-auth-opt-client-credentials"),
            ],
            "none",
        )
    }

    pub fn load_options(&self) -> Vec<Opt> {
        self.opts(
            "initial_load",
            &[
                ("paged-read", "sync-load-opt-paged-read"),
                ("storage-copy", "sync-load-opt-storage-copy"),
                ("bulk-export", "sync-load-opt-bulk-export"),
                ("none", "sync-load-opt-none"),
            ],
            "paged-read",
        )
    }

    pub fn trigger_options(&self) -> Vec<Opt> {
        self.opts(
            "trigger",
            &[
                ("manual", "sync-trigger-opt-manual"),
                ("interval", "sync-trigger-opt-interval"),
                ("continuous", "sync-trigger-opt-continuous"),
                ("subscription", "sync-trigger-opt-subscription"),
            ],
            "manual",
        )
    }

    pub fn conflict_options(&self) -> Vec<Opt> {
        self.opts(
            "conflict",
            &[
                ("source-wins", "sync-conflict-opt-source-wins"),
                (
                    "skip-if-target-newer",
                    "sync-conflict-opt-skip-if-target-newer",
                ),
                ("fail", "sync-conflict-opt-fail"),
            ],
            "source-wins",
        )
    }
}

fn endpoint_options(s: &SyncService) -> Vec<EndpointOption> {
    s.runtime()
        .env
        .registry
        .snapshot()
        .endpoints()
        .iter()
        .map(|e| EndpointOption {
            name: e.name().to_string(),
            label: format!(
                "{} — {} ({:?})",
                e.name(),
                e.spec.display_name,
                e.spec.fhir_version
            ),
        })
        .collect()
}

async fn new_page(
    State(state): State<WebState>,
    locale: RequestLocale,
    rv: RequestVersion,
    rt: RequestTenant,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let s = service();
    // `/ui/sync/new?source=<endpoint>` (the endpoint's sync page) preselects
    // the source.
    let mut form = HashMap::new();
    if let Some(src) = q.get("source").filter(|v| !v.is_empty()) {
        form.insert("source_kind".to_string(), "endpoint".to_string());
        form.insert("source_endpoint".to_string(), src.clone());
    }
    render(SyncNewPage {
        status: current_status(&state, rv.0, &rt),
        i18n: I18n::new(locale),
        active_page: "sync",
        available: s.is_some(),
        endpoints: s.as_deref().map(endpoint_options).unwrap_or_default(),
        errors: vec![],
        form,
    })
}

/// Builds the API body (with `secrets`) from the form fields.
pub(crate) fn body_from_form(f: &HashMap<String, String>) -> Value {
    let get = |k: &str| f.get(k).map(|s| s.trim()).filter(|s| !s.is_empty());
    let mut secrets = serde_json::Map::new();
    let mut peer = |side: &str| -> Value {
        if get(&format!("{side}_kind")) == Some("external") {
            let auth_type = get(&format!("{side}_auth")).unwrap_or("none");
            let mut auth = json!({"type": auth_type});
            let secret = get(&format!("{side}_secret"));
            match auth_type {
                "bearer" => {
                    if let Some(s) = secret {
                        secrets.insert(format!("{side}.auth.token"), json!({"set": s}));
                    }
                }
                "basic" => {
                    auth["username"] = json!(get(&format!("{side}_username")).unwrap_or(""));
                    if let Some(s) = secret {
                        secrets.insert(format!("{side}.auth.password"), json!({"set": s}));
                    }
                }
                "client-credentials" => {
                    auth["tokenUrl"] = json!(get(&format!("{side}_token_url")).unwrap_or(""));
                    auth["clientId"] = json!(get(&format!("{side}_client_id")).unwrap_or(""));
                    if let Some(sc) = get(&format!("{side}_scope")) {
                        auth["scope"] = json!(sc);
                    }
                    if let Some(s) = secret {
                        secrets.insert(format!("{side}.auth.clientSecret"), json!({"set": s}));
                    }
                }
                _ => {}
            }
            json!({"kind": "external", "baseUrl": get(&format!("{side}_url")).unwrap_or(""), "auth": auth})
        } else {
            json!({"kind": "endpoint", "name": get(&format!("{side}_endpoint")).unwrap_or("")})
        }
    };
    let source = peer("source");
    let target = peer("target");
    let num = |k: &str, d: u32| get(k).and_then(|v| v.parse::<u32>().ok()).unwrap_or(d);
    let trigger = match get("trigger").unwrap_or("manual") {
        "interval" => json!({"type": "interval", "everySecs": num("every_secs", 3600)}),
        "continuous" => json!({"type": "continuous", "pollSecs": num("poll_secs", 30)}),
        "subscription" => {
            json!({"type": "subscription", "fallbackPollSecs": num("poll_secs", 300)})
        }
        _ => json!({"type": "manual"}),
    };
    let types: Vec<String> = get("resource_types")
        .map(|s| {
            s.split([',', ' '])
                .filter(|t| !t.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    json!({
        "name": get("name").unwrap_or(""),
        "description": get("description"),
        "source": source,
        "target": target,
        "resourceTypes": types,
        "initialLoad": get("initial_load").unwrap_or("paged-read"),
        "includeHistory": get("include_history") == Some("on"),
        "trigger": trigger,
        "conflict": get("conflict").unwrap_or("source-wins"),
        "propagateDeletes": get("propagate_deletes") == Some("on"),
        "batchSize": num("batch_size", 200),
        "enabled": get("enabled") == Some("on"),
        "secrets": Value::Object(secrets),
    })
}

/// Parses an `application/x-www-form-urlencoded` body.
pub(crate) fn parse_form(body: &[u8]) -> HashMap<String, String> {
    form_urlencoded::parse(body).into_owned().collect()
}

fn error_lines(e: &SyncError) -> Vec<String> {
    match e {
        SyncError::Invalid(v) => {
            v.0.iter()
                .map(|f| {
                    if f.field.is_empty() {
                        f.message.clone()
                    } else {
                        format!("{}: {}", f.field, f.message)
                    }
                })
                .collect()
        }
        other => vec![other.to_string()],
    }
}

fn ui_actor(admin: Option<&helios_admin_auth::AdminUser>) -> String {
    admin
        .map(|a| format!("admin:{}", a.0))
        .unwrap_or_else(|| "console".into())
}

async fn create(
    State(state): State<WebState>,
    locale: RequestLocale,
    rv: RequestVersion,
    rt: RequestTenant,
    admin: Option<Extension<helios_admin_auth::AdminUser>>,
    body: Bytes,
) -> Response {
    let Some(s) = service() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "sync is not enabled").into_response();
    };
    let mut form = parse_form(&body);
    match s
        .create(
            body_from_form(&form),
            &ui_actor(admin.as_ref().map(|e| &e.0)),
        )
        .await
    {
        Ok(created) => {
            let id = created
                .job
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            Redirect::to(&format!("/ui/sync/{id}")).into_response()
        }
        Err(e) => {
            // Never echo credentials back into the form.
            form.retain(|k, _| !k.ends_with("_secret"));
            let page = SyncNewPage {
                status: current_status(&state, rv.0, &rt),
                i18n: I18n::new(locale),
                active_page: "sync",
                available: true,
                endpoints: endpoint_options(&s),
                errors: error_lines(&e),
                form,
            };
            (StatusCode::UNPROCESSABLE_ENTITY, render(page)).into_response()
        }
    }
}

/// A run row.
pub(crate) struct RunRow {
    pub id: String,
    pub state_key: String,
    pub state: String,
    pub reason: String,
    pub created: String,
    pub progress: String,
    pub error: String,
}

impl RunRow {
    pub fn tone(&self) -> &'static str {
        state_look(&self.state_key).0
    }
    pub fn icon(&self) -> &'static str {
        state_look(&self.state_key).1
    }
}

fn run_row(i18n: &I18n, r: &SyncRun) -> RunRow {
    let key = state_label(r.state);
    RunRow {
        id: r.id.clone(),
        state_key: key.into(),
        state: state_text(i18n, key),
        reason: i18n.t(&format!("sync-reason-{}", reason_key(&r.reason))),
        created: r.created_at.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
        progress: progress_label(i18n, r),
        error: r.error.clone().unwrap_or_default(),
    }
}

#[derive(Template)]
#[template(path = "pages/sync-job.html")]
pub(crate) struct SyncJobPage {
    pub status: crate::Status,
    pub i18n: I18n,
    pub active_page: &'static str,
    pub lede: String,
    pub row: JobRow,
    pub definition: String,
    /// The definition as label → value rows (G5-27).
    pub summary: Vec<helios_ui_chrome::ds::Row>,
    pub runs: Vec<RunRow>,
    pub active: bool,
    pub retryable: bool,
}

async fn job_page(
    State(state): State<WebState>,
    locale: RequestLocale,
    rv: RequestVersion,
    rt: RequestTenant,
    Path(id): Path<String>,
) -> Response {
    let i18n = I18n::new(locale);
    let status = current_status(&state, rv.0, &rt);
    let Some(s) = service() else {
        return crate::render_not_found(status, i18n, "sync", "/ui/sync", "Sync");
    };
    let Ok(job) = s.job(&id).await else {
        return crate::render_not_found(status, i18n, "sync", "/ui/sync", "Sync");
    };
    let runs = s.runs(&id, 50).await.unwrap_or_default();
    let spec = helios_sync::secrets::redacted_job(&job)["spec"].clone();
    let definition = serde_json::to_string_pretty(&spec).unwrap_or_default();
    let summary = definition_rows(&i18n, &job, &spec);
    let last = runs.first();
    let row = job_row(&i18n, &job, last);
    let mut lede = format!(
        "{} → {}\u{a0}·\u{a0}{}",
        row.source, row.target, row.trigger
    );
    if !row.enabled {
        lede.push_str(&format!("\u{a0}·\u{a0}{}", i18n.t("sync-disabled")));
    }
    let run_rows = runs.iter().map(|r| run_row(&i18n, r)).collect();
    render(SyncJobPage {
        status,
        i18n,
        active_page: "sync",
        lede,
        row,
        definition,
        summary,
        active: last.is_some_and(|r| !r.state.is_terminal()),
        retryable: last
            .is_some_and(|r| matches!(r.state, SyncRunState::Failed | SyncRunState::Cancelled)),
        runs: run_rows,
    })
}

/// A job's definition as readable rows (G5-27); the raw JSON stays in a
/// collapsed disclosure.
fn definition_rows(i18n: &I18n, job: &SyncJob, spec: &Value) -> Vec<helios_ui_chrome::ds::Row> {
    use helios_ui_chrome::ds::Row;
    let yes_no = |b: bool| i18n.t(if b { "sync-yes" } else { "sync-no" });
    let s = |k: &str| {
        spec.get(k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let types = spec
        .get("resourceTypes")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| "*".to_string());
    vec![
        Row::mono(i18n.t("sync-source"), peer_label(&job.spec.source)),
        Row::mono(i18n.t("sync-target"), peer_label(&job.spec.target)),
        Row::new(
            i18n.t("sync-col-trigger"),
            trigger_label(i18n, &job.spec.trigger),
        ),
        Row::new(
            i18n.t("sync-initial-load"),
            i18n.t(&format!("sync-load-opt-{}", s("initialLoad"))),
        ),
        Row::new(
            i18n.t("sync-conflict"),
            i18n.t(&format!("sync-conflict-opt-{}", s("conflict"))),
        ),
        Row::new(
            i18n.t("sync-propagate-deletes"),
            yes_no(
                spec.get("propagateDeletes")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            ),
        ),
        Row::new(
            i18n.t("sync-batch-size"),
            spec.get("batchSize")
                .and_then(Value::as_u64)
                .map(|n| i18n.num(n))
                .unwrap_or_default(),
        ),
        Row::mono(i18n.t("sync-resource-types"), types),
        Row::new(i18n.t("sync-enabled"), yes_no(job.spec.enabled)),
    ]
}

async fn job_action(
    Path((id, action)): Path<(String, String)>,
    admin: Option<Extension<helios_admin_auth::AdminUser>>,
) -> Response {
    let Some(s) = service() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "sync is not enabled").into_response();
    };
    let actor = ui_actor(admin.as_ref().map(|e| &e.0));
    let r: Result<Option<String>, SyncError> = match action.as_str() {
        "run" => s.run_now(&id, &actor).await.map(|r| Some(r.id)),
        "retry" => s.retry(&id, &actor).await.map(|r| Some(r.id)),
        "cancel" => s.cancel(&id, &actor).await.map(|_| None),
        "delete" => {
            return match s.delete(&id, &actor).await {
                Ok(()) => Redirect::to("/ui/sync").into_response(),
                Err(e) => (StatusCode::CONFLICT, e.to_string()).into_response(),
            };
        }
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    match r {
        Ok(Some(run)) => Redirect::to(&format!("/ui/sync/runs/{run}")).into_response(),
        Ok(None) => Redirect::to(&format!("/ui/sync/{id}")).into_response(),
        Err(e) => (
            StatusCode::CONFLICT,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            e.to_string(),
        )
            .into_response(),
    }
}

/// A log line view.
pub(crate) struct LogView {
    pub at: String,
    pub level: &'static str,
    /// Localized `level`.
    pub level_label: String,
    pub message: String,
}

fn log_view(i18n: &I18n, l: &SyncLogLine) -> LogView {
    let level = match l.level {
        LogLevel::Info => "info",
        LogLevel::Warn => "warn",
        LogLevel::Error => "error",
    };
    LogView {
        at: l.at.format("%H:%M:%S").to_string(),
        level,
        level_label: i18n.t(&format!("sync-level-{level}")),
        message: l.message.clone(),
    }
}

/// The live part of the run page.
#[derive(Template)]
#[template(path = "partials/sync_run_status.html")]
pub(crate) struct RunStatusFragment {
    pub i18n: I18n,
    pub run: RunRow,
    /// (raw key for `data-counter`, localized label, formatted number).
    pub counters: Vec<(&'static str, String, String)>,
    pub phase: String,
    pub current_type: String,
    pub live: bool,
    pub percent: Option<u8>,
    pub progress_label: String,
    pub csrf: Option<String>,
    pub log: Vec<LogView>,
    pub conflicts: Vec<SyncConflict>,
}

#[derive(Template)]
#[template(path = "pages/sync-run.html")]
pub(crate) struct SyncRunPage {
    pub status: crate::Status,
    pub i18n: I18n,
    pub active_page: &'static str,
    pub job_id: String,
    pub job_name: String,
    pub fragment_html: String,
}

impl SyncRunPage {
    /// Sync jobs / <job>.
    fn crumbs(&self) -> Vec<helios_ui_chrome::ds::Crumb> {
        vec![
            helios_ui_chrome::ds::Crumb::link("/ui/sync", self.i18n.t("sync-title")),
            helios_ui_chrome::ds::Crumb::link(
                format!("/ui/sync/{}", self.job_id),
                self.job_name.clone(),
            ),
        ]
    }
}

async fn fragment(
    s: &SyncService,
    run: &SyncRun,
    i18n: I18n,
    csrf: Option<String>,
) -> RunStatusFragment {
    let mut log = s.log(&run.id, 0, 1000).await.unwrap_or_default();
    let tail = log.len().saturating_sub(100);
    let log: Vec<LogView> = log
        .drain(tail..)
        .rev()
        .map(|l| log_view(&i18n, &l))
        .collect();
    let phase = match run.cursor.phase.as_str() {
        "" => String::new(),
        p @ ("initial" | "incremental") => i18n.t(&format!("sync-phase-{p}")),
        other => other.to_string(),
    };
    RunStatusFragment {
        run: run_row(&i18n, run),
        counters: counters(run)
            .into_iter()
            .map(|(k, n)| (k, i18n.t(&format!("sync-counter-{k}")), i18n.num(n)))
            .collect(),
        phase,
        current_type: run.cursor.current_type.clone().unwrap_or_default(),
        live: !run.state.is_terminal(),
        percent: run_percent(run),
        progress_label: progress_label(&i18n, run),
        csrf,
        log,
        conflicts: s.conflicts(&run.id, 200).await.unwrap_or_default(),
        i18n,
    }
}

async fn run_page(
    State(state): State<WebState>,
    locale: RequestLocale,
    rv: RequestVersion,
    rt: RequestTenant,
    Path(run_id): Path<String>,
) -> Response {
    let status = current_status(&state, rv.0, &rt);
    let Some(s) = service() else {
        return crate::render_not_found(status, I18n::new(locale), "sync", "/ui/sync", "Sync");
    };
    let Ok(run) = s.run(&run_id).await else {
        return crate::render_not_found(status, I18n::new(locale), "sync", "/ui/sync", "Sync");
    };
    let job_name = s
        .job(&run.job_id)
        .await
        .map(|j| j.spec.name)
        .unwrap_or_default();
    let csrf = status.csrf_token().map(str::to_string);
    render(SyncRunPage {
        status,
        i18n: I18n::new(locale),
        active_page: "sync",
        job_id: run.job_id.clone(),
        job_name,
        fragment_html: fragment(&s, &run, I18n::new(locale), csrf)
            .await
            .render()
            .unwrap_or_default(),
    })
}

async fn run_status(
    State(state): State<WebState>,
    locale: RequestLocale,
    rv: RequestVersion,
    rt: RequestTenant,
    Path(run_id): Path<String>,
) -> Response {
    let Some(s) = service() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let csrf = current_status(&state, rv.0, &rt)
        .csrf_token()
        .map(str::to_string);
    match s.run(&run_id).await {
        Ok(run) => render(fragment(&s, &run, I18n::new(locale), csrf).await),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn resolve(
    Path((run, rtype, rid, action)): Path<(String, String, String, String)>,
    admin: Option<Extension<helios_admin_auth::AdminUser>>,
) -> Response {
    let Some(s) = service() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match s
        .resolve_conflict(
            &run,
            &rtype,
            &rid,
            &action,
            &ui_actor(admin.as_ref().map(|e| &e.0)),
        )
        .await
    {
        Ok(_) => Redirect::to(&format!("/ui/sync/runs/{run}")).into_response(),
        Err(e) => (StatusCode::CONFLICT, e.to_string()).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_to_body() {
        let f = parse_form(
            b"name=push&source_kind=endpoint&source_endpoint=default&target_kind=external\
              &target_url=https%3A%2F%2Fhapi.example.org%2Ffhir&target_auth=bearer&target_secret=t0k\
              &trigger=interval&every_secs=600&resource_types=Patient%2C+Observation\
              &initial_load=paged-read&conflict=fail&propagate_deletes=on&enabled=on",
        );
        let b = body_from_form(&f);
        assert_eq!(b["source"], json!({"kind": "endpoint", "name": "default"}));
        assert_eq!(b["target"]["baseUrl"], "https://hapi.example.org/fhir");
        assert_eq!(b["target"]["auth"]["type"], "bearer");
        assert!(
            b["target"]["auth"].get("token").is_none(),
            "secrets travel in `secrets` only"
        );
        assert_eq!(b["secrets"]["target.auth.token"], json!({"set": "t0k"}));
        assert_eq!(b["trigger"], json!({"type": "interval", "everySecs": 600}));
        assert_eq!(b["resourceTypes"], json!(["Patient", "Observation"]));
        assert_eq!(b["conflict"], "fail");
        assert_eq!(b["propagateDeletes"], true);
        assert_eq!(b["enabled"], true);
        let spec: helios_endpoints::sync::SyncJobSpec = {
            let mut v = b.clone();
            v.as_object_mut().unwrap().remove("secrets");
            v["target"]["auth"]["token"] = json!("hmsec:v1:k:AAAAAAAAAAAAAAAA:AA");
            serde_json::from_value(v).unwrap()
        };
        assert_eq!(spec.batch_size, 200);

        let f = parse_form(
            b"name=pull&source_kind=external&source_url=https%3A%2F%2Fs.example.org&source_auth=client-credentials\
              &source_token_url=https%3A%2F%2Fs.example.org%2Ftoken&source_client_id=c&source_scope=system%2F*.rs\
              &source_secret=cs&target_kind=endpoint&target_endpoint=lab&trigger=continuous&poll_secs=15",
        );
        let b = body_from_form(&f);
        assert_eq!(b["source"]["auth"]["clientId"], "c");
        assert_eq!(b["source"]["auth"]["scope"], "system/*.rs");
        assert_eq!(
            b["secrets"]["source.auth.clientSecret"],
            json!({"set": "cs"})
        );
        assert_eq!(b["trigger"], json!({"type": "continuous", "pollSecs": 15}));
        assert_eq!(b["enabled"], false);
        let f = parse_form(b"source_kind=external&source_auth=basic&source_username=u&source_secret=p&trigger=subscription");
        let b = body_from_form(&f);
        assert_eq!(b["source"]["auth"]["username"], "u");
        assert_eq!(b["secrets"]["source.auth.password"], json!({"set": "p"}));
        assert_eq!(b["trigger"]["type"], "subscription");
    }

    #[test]
    fn labels() {
        let en = I18n::new(RequestLocale::default());
        assert_eq!(
            trigger_label(&en, &SyncTrigger::Interval { every_secs: 60 }),
            "Every 60 s"
        );
        assert_eq!(trigger_label(&en, &SyncTrigger::Manual), "Manual");
        assert!(trigger_label(&en, &SyncTrigger::Continuous { poll_secs: 5 }).contains('5'));
        assert!(
            trigger_label(
                &en,
                &SyncTrigger::Subscription {
                    fallback_poll_secs: 9,
                    notify_secret: None
                }
            )
            .contains('9')
        );
        assert_eq!(state_label(SyncRunState::Cancelled), "cancelled");
        assert_eq!(state_text(&en, "cancelled"), "Cancelled");
        assert_eq!(peer_label(&SyncPeer::Endpoint { name: "a".into() }), "a");
        let job = redacted_to_job(&json!({
            "id": "j", "revision": 1, "createdAt": "2026-01-01T00:00:00Z", "updatedAt": "2026-01-01T00:00:00Z",
            "spec": {"name": "n", "source": {"kind": "endpoint", "name": "a"},
                     "target": {"kind": "external", "baseUrl": "https://x.example.org",
                                "auth": {"type": "bearer", "token": {"set": true}}}}
        }))
        .unwrap();
        let row = job_row(&en, &job, None);
        assert_eq!(row.state_key, "never");
        assert_eq!(row.state, "Never run");
        assert_eq!(row.target, "https://x.example.org");
    }

    #[test]
    fn errors_are_listed() {
        let mut v = helios_endpoints::model::ValidationErrors::default();
        v.push("name", "bad");
        v.push("", "whole body");
        assert_eq!(
            error_lines(&SyncError::Invalid(v)),
            vec!["name: bad", "whole body"]
        );
        assert_eq!(error_lines(&SyncError::NoKeyRing).len(), 1);
    }

    #[test]
    fn catalogs_define_the_same_sync_keys() {
        use std::collections::BTreeSet;
        let keys = |locale: &str| -> BTreeSet<String> {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../locales")
                .join(locale)
                .join("sync.ftl");
            std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
                .lines()
                .filter_map(|l| l.split_once(" = ").map(|(k, _)| k.trim().to_string()))
                .filter(|k| !k.starts_with('#') && !k.is_empty())
                .collect()
        };
        let en = keys("en");
        assert!(en.len() > 10);
        assert_eq!(en, keys("zh-Hant"));
    }
}
