//! Validation scan console page (`/ui/e/{ep}/data/validation-scan`, the
//! data page `/ui/validation-scan` scoped to an endpoint): start a scan of
//! the endpoint's stored resources with a type filter and a preview of the
//! validator settings it will use, follow its progress, read the verdict
//! ("N invalid of M"), the totals by type and by issue, and drill down to
//! the failing resources — each linking to the resource and listing its
//! issues — with CSV / NDJSON downloads.
//!
//! Server-rendered over the process-global `helios_validation_scan`
//! service (no self-calls). While a scan is queued or running, the status
//! and the failure list re-fetch themselves every 2 s (htmx); a finished
//! scan's fragments carry no trigger. Every control is a real form or link.
//! Starting, pausing, resuming and cancelling need the endpoint's admin
//! role, as the admin API does.

use std::collections::BTreeMap;
use std::sync::Arc;

use askama::Template;
use axum::{
    Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use helios_endpoints::ConsoleRole;
use helios_validation_scan::{
    FailureFilter, ScanError, ScanRecord, ScanService, ScanSpec, ScanState, export,
};
use serde::Deserialize;
use serde_json::Value;

use crate::i18n::{I18n, RequestLocale};
use crate::{RequestTenant, RequestVersion, Status, WebState, current_status, render};

/// Failing resources per page of the drill-down.
const PAGE: u64 = 25;

/// The routes (merged into the console router).
pub(crate) fn routes() -> Router<WebState> {
    Router::new()
        .route("/ui/validation-scan", get(page))
        .route("/ui/validation-scan/start", post(start))
        .route("/ui/validation-scan/status", get(status_fragment))
        .route("/ui/validation-scan/failures", get(failures_fragment))
        .route("/ui/validation-scan/hint", get(hint_fragment))
        .route("/ui/validation-scan/{id}/export", get(export_file))
        .route("/ui/validation-scan/{id}/{action}", post(action))
}

fn service() -> Option<Arc<ScanService>> {
    helios_validation_scan::global()
}

/// The endpoint this request works on: its scope, else the default one.
fn endpoint_name(rt: &RequestTenant) -> String {
    rt.scope
        .as_ref()
        .map(|s| s.name().to_string())
        .unwrap_or_else(|| "default".to_string())
}

/// `/ui/e/{ep}/data{sub}`, or `/ui{sub}` without the manager.
fn data_href(rt: &RequestTenant, sub: &str) -> String {
    match &rt.scope {
        Some(s) => s.href(&format!("/data{sub}")),
        None => format!("/ui{sub}"),
    }
}

/// The query every view of the page shares.
#[derive(Debug, Default, Deserialize, Clone)]
pub(crate) struct ViewQuery {
    #[serde(default)]
    scan: Option<String>,
    #[serde(default, rename = "type")]
    resource_type: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    page: Option<u64>,
    /// An error to show (after a refused action).
    #[serde(default)]
    error: Option<String>,
    /// The result tab: `issues`, `types`, `failures` or `history`.
    #[serde(default)]
    tab: Option<String>,
    /// `1`: the "by type" tab lists every type, not only those with findings.
    #[serde(default)]
    all: Option<String>,
}

impl ViewQuery {
    fn filter(&self) -> FailureFilter {
        let clean = |s: &Option<String>| s.clone().filter(|v| !v.trim().is_empty());
        FailureFilter {
            resource_type: clean(&self.resource_type),
            code: clean(&self.code),
        }
    }

    /// The result tab this view opens on. A filter or a page of the
    /// failure list (the deep links of the issue and type tables, and the
    /// old `#vscan-failures` links) opens the failure list.
    fn tab(&self) -> Tab {
        match self.tab.as_deref() {
            Some("issues") => Tab::Issues,
            Some("types") => Tab::Types,
            Some("failures") => Tab::Failures,
            Some("history") => Tab::History,
            _ => {
                let f = self.filter();
                if f.resource_type.is_some() || f.code.is_some() || self.page.unwrap_or(1) > 1 {
                    Tab::Failures
                } else {
                    Tab::Issues
                }
            }
        }
    }

    fn all_types(&self) -> bool {
        self.all.as_deref() == Some("1")
    }
}

/// The result tabs of a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tab {
    Issues,
    Types,
    Failures,
    History,
}

impl Tab {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Tab::Issues => "issues",
            Tab::Types => "types",
            Tab::Failures => "failures",
            Tab::History => "history",
        }
    }
}

fn enc(s: &str) -> String {
    form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// `?scan=…&tab=…&type=…&code=…&page=…` for links within the page.
fn query_string(scan: &str, tab: Tab, filter: &FailureFilter, page: u64) -> String {
    let mut q = format!("?scan={}&tab={}", enc(scan), tab.as_str());
    if let Some(t) = &filter.resource_type {
        q.push_str(&format!("&type={}", enc(t)));
    }
    if let Some(c) = &filter.code {
        q.push_str(&format!("&code={}", enc(c)));
    }
    if page > 1 {
        q.push_str(&format!("&page={page}"));
    }
    q
}

/// One label/value line of the settings preview.
pub(crate) struct SettingRow {
    pub label: String,
    pub value: String,
    pub mono: bool,
}

fn yes_no(i18n: &I18n, b: bool) -> String {
    i18n.t(if b { "vscan-yes" } else { "vscan-no" })
}

fn settings_rows(i18n: &I18n, s: &Value) -> Vec<SettingRow> {
    let text = |k: &str| s.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let flag = |k: &str| s.get(k).and_then(Value::as_bool).unwrap_or(false);
    let mut mode = i18n.t(&format!("mgr-validation-mode-{}", text("mode")));
    if flag("inherited") {
        mode = i18n.t_arg("vscan-setting-inherited", "value", mode);
    }
    let required: Vec<String> = s
        .get("requiredProfiles")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|r| {
                    format!(
                        "{} → {}",
                        r["resourceType"].as_str().unwrap_or(""),
                        r["profile"].as_str().unwrap_or("")
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let mut rows = vec![
        SettingRow {
            label: i18n.t("vscan-setting-scan-as"),
            value: i18n.t("vscan-setting-scan-as-value"),
            mono: false,
        },
        SettingRow {
            label: i18n.t("vscan-setting-mode"),
            value: mode,
            mono: false,
        },
        SettingRow {
            label: i18n.t("vscan-setting-terminology"),
            value: i18n.t(&format!("mgr-term-check-{}", text("terminology"))),
            mono: false,
        },
        SettingRow {
            label: i18n.t("vscan-setting-stored-profiles"),
            value: yes_no(i18n, flag("storedProfiles")),
            mono: false,
        },
        SettingRow {
            label: i18n.t("vscan-setting-required-profiles"),
            value: if required.is_empty() {
                i18n.t("vscan-none")
            } else {
                required.join("\n")
            },
            mono: !required.is_empty(),
        },
        SettingRow {
            label: i18n.t("vscan-setting-meta-profiles"),
            value: yes_no(i18n, flag("metaProfiles")),
            mono: false,
        },
        SettingRow {
            label: i18n.t("vscan-setting-fhir-version"),
            value: text("fhirVersion"),
            mono: true,
        },
    ];
    if let Some(server) = s.get("terminologyServer").and_then(Value::as_str) {
        rows.push(SettingRow {
            label: i18n.t("vscan-setting-terminology-server"),
            value: server.to_string(),
            mono: true,
        });
    }
    rows
}

/// "Enforce · Built-in first, then terminology server · FHIR 4.0.1": the
/// validator settings at a glance, for the line under the page title.
fn settings_digest(i18n: &I18n, s: &Value) -> Vec<String> {
    let text = |k: &str| s.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let mut parts = vec![i18n.t(&format!("mgr-validation-mode-{}", text("mode")))];
    if !text("terminology").is_empty() {
        parts.push(i18n.t(&format!("mgr-term-check-{}", text("terminology"))));
    }
    if !text("fhirVersion").is_empty() {
        parts.push(format!("FHIR {}", text("fhirVersion")));
    }
    parts
}

/// A scan state's pill tone and icon.
fn look(state: ScanState) -> &'static str {
    match state {
        ScanState::Queued | ScanState::Cancelled => "muted",
        ScanState::Running => "info",
        ScanState::Paused => "warn",
        ScanState::Completed => "ok",
        ScanState::Failed => "danger",
    }
}

fn when(t: Option<chrono::DateTime<chrono::Utc>>) -> String {
    t.map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_default()
}

/// One row of the "by type" table.
pub(crate) struct TypeRow {
    pub resource_type: String,
    pub planned: String,
    pub scanned: String,
    pub invalid: String,
    pub invalid_n: u64,
    pub warnings: String,
    pub warnings_n: u64,
    pub skipped: String,
    pub href: String,
}

/// One row of the "by issue" tables.
pub(crate) struct IssueRow {
    pub severity: String,
    pub tone: &'static str,
    pub code: String,
    pub path: String,
    pub count: String,
    pub resources: String,
    pub sample: String,
    pub href: Option<String>,
}

/// The issue rows of one severity.
pub(crate) struct IssueGroup {
    /// `error`, `warning` or `information`.
    pub severity: String,
    pub tone: &'static str,
    /// "Errors · 3 kinds".
    pub title: String,
    pub rows: Vec<IssueRow>,
}

impl IssueGroup {
    /// The group's severity as its rows show it (the badge text).
    fn label(&self) -> String {
        self.rows
            .first()
            .map(|r| r.severity.clone())
            .unwrap_or_else(|| self.severity.clone())
    }
}

/// One tab of the result tab strip.
pub(crate) struct TabLink {
    pub label: String,
    pub count: Option<String>,
    pub href: String,
    pub current: bool,
}

/// One KPI tile of the summary.
pub(crate) struct Kpi {
    pub label: String,
    pub value: String,
    pub sub: String,
    pub tone: &'static str,
    pub href: String,
}

/// The live part of a scan: state, progress, verdict, KPI tiles, the
/// result tabs and — on the issue and type tabs — that tab's table.
#[derive(Template)]
#[template(path = "partials/validation_scan_status.html")]
pub(crate) struct StatusFragment {
    pub i18n: I18n,
    pub id: String,
    pub poll: Option<String>,
    pub state: String,
    pub tone: &'static str,
    pub live: bool,
    pub pausing: bool,
    pub cancelling: bool,
    pub percent: Option<u8>,
    pub progress_label: String,
    pub verdict: String,
    pub verdict_tone: &'static str,
    pub error: String,
    pub started: String,
    pub finished: String,
    pub created_by: String,
    pub can_pause: bool,
    pub can_resume: bool,
    pub can_cancel: bool,
    pub can_run: bool,
    pub csrf: Option<String>,
    pub kpis: Vec<Kpi>,
    pub tab: &'static str,
    pub tabs: Vec<TabLink>,
    /// The type rows shown (only those with findings unless `all_types`).
    pub types: Vec<TypeRow>,
    pub all_types: bool,
    /// "N types without findings are hidden" (empty when none is hidden).
    pub types_hidden: String,
    /// The link that flips `all_types`.
    pub types_toggle: String,
    pub types_toggle_label: String,
    pub issue_groups: Vec<IssueGroup>,
    pub issues_more: String,
    pub dropped_note: String,
    /// "N package resources skipped" / "N AuditEvents skipped" lines.
    pub skipped: Vec<String>,
    /// The by-type table has a "skipped" column (package resources skipped).
    pub show_skipped: bool,
    pub settings: Vec<SettingRow>,
    pub limits: String,
}

impl StatusFragment {
    /// The run card's title: "started → finished" (just "started" while live).
    fn run_title(&self) -> String {
        if self.finished.is_empty() {
            self.started.clone()
        } else {
            format!("{} → {}", self.started, self.finished)
        }
    }

    /// The by-type table's columns (a Skipped column when package
    /// resources were skipped).
    fn type_cols(&self) -> Vec<helios_ui_chrome::ds::Col> {
        use helios_ui_chrome::ds::Col;
        let mut cols = vec![
            Col::new(self.i18n.t("vscan-col-type")),
            Col::num(self.i18n.t("vscan-col-invalid")),
            Col::num(self.i18n.t("vscan-col-warnings")),
            Col::num(self.i18n.t("vscan-col-scanned")),
        ];
        if self.show_skipped {
            cols.push(Col::num(self.i18n.t("vscan-col-skipped")));
        }
        cols
    }

    /// The by-type table's empty row: still planning, or nothing to report.
    fn types_empty_text(&self) -> String {
        if self.live {
            self.i18n.t("vscan-progress-planning")
        } else {
            self.i18n.t("vscan-types-all-clean")
        }
    }

    fn new(i18n: I18n, rt: &RequestTenant, s: &ScanRecord, q: &ViewQuery, can_run: bool) -> Self {
        let filter = q.filter();
        let tab = q.tab();
        let all_types = q.all_types();
        let c = &s.counters;
        let tone = look(s.state);
        let base = data_href(rt, "/validation-scan");
        let live = s.state.is_live();
        let num = |n: u64| i18n.num(n);
        let verdict_args =
            |key: &str| i18n.t_arg2(key, "invalid", num(c.invalid), "total", num(c.scanned));
        let (verdict, verdict_tone) = match s.state {
            ScanState::Completed if c.invalid == 0 => (
                i18n.t_arg("vscan-verdict-safe", "total", num(c.scanned)),
                "ok",
            ),
            ScanState::Completed => (verdict_args("vscan-verdict-unsafe"), "danger"),
            _ => (verdict_args("vscan-verdict-partial"), "warn"),
        };
        let progress_label = if c.planned > 0 {
            i18n.t_arg2(
                "vscan-progress",
                "scanned",
                num(c.scanned),
                "planned",
                num(c.planned),
            )
        } else {
            i18n.t("vscan-progress-planning")
        };
        let link =
            |tab: Tab, f: &FailureFilter| format!("{base}{}", query_string(&s.id, tab, f, 1));
        let none = FailureFilter::default();

        // By type: the types with findings, worst first; every type on demand.
        let mut typed: Vec<(&String, &helios_validation_scan::TypeCounts)> =
            c.by_type.iter().collect();
        if !all_types {
            typed.retain(|(_, n)| n.invalid > 0 || n.warnings_only > 0);
            typed.sort_by(|a, b| {
                b.1.invalid
                    .cmp(&a.1.invalid)
                    .then(b.1.warnings_only.cmp(&a.1.warnings_only))
                    .then(a.0.cmp(b.0))
            });
        }
        let with_findings = c
            .by_type
            .values()
            .filter(|n| n.invalid > 0 || n.warnings_only > 0)
            .count() as u64;
        let types_hidden = c.by_type.len() as u64 - with_findings;
        let types = typed
            .into_iter()
            .map(|(t, n)| TypeRow {
                resource_type: t.clone(),
                planned: num(n.planned),
                scanned: num(n.scanned),
                invalid: num(n.invalid),
                invalid_n: n.invalid,
                warnings: num(n.warnings_only),
                warnings_n: n.warnings_only,
                skipped: num(n.skipped),
                href: link(
                    Tab::Failures,
                    &FailureFilter {
                        resource_type: Some(t.clone()),
                        code: None,
                    },
                ),
            })
            .collect();
        let types_toggle = {
            let mut h = link(Tab::Types, &none);
            if !all_types {
                h.push_str("&all=1");
            }
            h
        };
        let types_toggle_label = if all_types {
            i18n.t("vscan-types-only-findings")
        } else {
            i18n.t_arg("vscan-types-show-all", "count", c.by_type.len() as u64)
        };

        // By issue: grouped by severity, most widespread first.
        let sorted = c.issues_sorted();
        let shown = 50usize;
        let mut issue_groups: Vec<IssueGroup> = Vec::new();
        for i in sorted.iter().take(shown) {
            let error = i.severity == "error" || i.severity == "fatal";
            let sev = if error { "error" } else { i.severity.as_str() };
            let root = i.path.split('.').next().unwrap_or("").to_string();
            let row = IssueRow {
                severity: i.severity.clone(),
                tone: match sev {
                    "error" => "danger",
                    "warning" => "warn",
                    _ => "muted",
                },
                code: i.code.clone(),
                path: i.path.clone(),
                count: num(i.count),
                resources: num(i.resources),
                sample: i.sample.clone(),
                // Only errors make a resource fail; a warning's code
                // would filter the list to nothing useful.
                href: error.then(|| {
                    link(
                        Tab::Failures,
                        &FailureFilter {
                            resource_type: (!root.is_empty()).then_some(root),
                            code: Some(i.code.clone()),
                        },
                    )
                }),
            };
            match issue_groups.last_mut() {
                Some(g) if g.severity == sev => g.rows.push(row),
                _ => issue_groups.push(IssueGroup {
                    severity: sev.to_string(),
                    tone: row.tone,
                    title: String::new(),
                    rows: vec![row],
                }),
            }
        }
        for g in &mut issue_groups {
            let key = match g.severity.as_str() {
                "error" => "vscan-group-errors",
                "warning" => "vscan-group-warnings",
                _ => "vscan-group-info",
            };
            g.title = i18n.t_arg("vscan-group-kinds", "count", g.rows.len() as u64);
            g.title = format!("{} · {}", i18n.t(key), g.title);
        }
        let hidden = sorted.len().saturating_sub(shown) as u64 + c.issues_untracked;

        let tabs = vec![
            TabLink {
                label: i18n.t("vscan-by-issue"),
                count: Some(num(sorted.len() as u64)),
                href: link(Tab::Issues, &none),
                current: tab == Tab::Issues,
            },
            TabLink {
                label: i18n.t("vscan-by-type"),
                count: Some(num(with_findings)),
                href: link(Tab::Types, &none),
                current: tab == Tab::Types,
            },
            TabLink {
                label: i18n.t("vscan-failures"),
                count: Some(num(c.invalid)),
                href: link(Tab::Failures, &filter),
                current: tab == Tab::Failures,
            },
            TabLink {
                label: i18n.t("vscan-history-tab"),
                count: None,
                href: link(Tab::History, &none),
                current: tab == Tab::History,
            },
        ];
        let skipped_n = c.skipped_package + c.skipped_audit_events;
        let kpis = vec![
            Kpi {
                label: i18n.t("vscan-col-scanned"),
                value: num(c.scanned),
                sub: if c.planned > 0 {
                    i18n.t_arg("vscan-kpi-of", "planned", num(c.planned))
                } else {
                    i18n.t("vscan-progress-planning")
                },
                tone: "",
                href: {
                    let mut h = link(Tab::Types, &none);
                    h.push_str("&all=1");
                    h
                },
            },
            Kpi {
                label: i18n.t("vscan-col-invalid"),
                value: num(c.invalid),
                sub: i18n.t("vscan-kpi-invalid-sub"),
                tone: if c.invalid > 0 { "danger" } else { "ok" },
                href: link(Tab::Failures, &none),
            },
            Kpi {
                label: i18n.t("vscan-col-warnings"),
                value: num(c.warnings_only),
                sub: i18n.t("vscan-kpi-warnings-sub"),
                tone: if c.warnings_only > 0 { "warn" } else { "" },
                href: link(Tab::Issues, &none),
            },
            Kpi {
                label: i18n.t("vscan-kpi-skipped"),
                value: num(skipped_n),
                sub: i18n.t("vscan-kpi-skipped-sub"),
                tone: "",
                href: {
                    let mut h = link(Tab::Types, &none);
                    h.push_str("&all=1");
                    h
                },
            },
        ];
        StatusFragment {
            id: s.id.clone(),
            poll: live.then(|| {
                let mut h = format!(
                    "/ui/validation-scan/status{}",
                    query_string(&s.id, tab, &filter, 1)
                );
                if all_types {
                    h.push_str("&all=1");
                }
                h
            }),
            state: i18n.t(&format!("vscan-state-{}", s.state.as_str())),
            tone,
            live,
            pausing: s.requested == Some(helios_validation_scan::ScanRequest::Pause),
            cancelling: s.requested == Some(helios_validation_scan::ScanRequest::Cancel),
            percent: c.percent(),
            progress_label,
            verdict,
            verdict_tone,
            error: s.error.clone().unwrap_or_default(),
            started: when(s.started_at.or(Some(s.created_at))),
            finished: when(s.finished_at),
            created_by: s.created_by.clone().unwrap_or_default(),
            can_pause: can_run && s.state.is_live() && s.requested.is_none(),
            can_resume: can_run && s.state == ScanState::Paused,
            can_cancel: can_run && s.state.is_active(),
            can_run,
            csrf: rt.csrf.clone(),
            kpis,
            tab: tab.as_str(),
            tabs,
            types,
            all_types,
            types_hidden: if !all_types && types_hidden > 0 {
                i18n.t_arg("vscan-types-hidden", "count", types_hidden)
            } else {
                String::new()
            },
            types_toggle,
            types_toggle_label,
            issue_groups,
            issues_more: if hidden > 0 {
                i18n.t_arg("vscan-issues-more", "count", num(hidden))
            } else {
                String::new()
            },
            dropped_note: if c.failures_dropped > 0 {
                i18n.t_arg2(
                    "vscan-failures-dropped",
                    "kept",
                    num(c.failures_recorded),
                    "dropped",
                    num(c.failures_dropped),
                )
            } else {
                String::new()
            },
            skipped: skipped_lines(&i18n, s),
            show_skipped: c.skipped_package > 0,
            settings: {
                let mut rows = settings_rows(&i18n, &s.settings);
                rows.push(SettingRow {
                    label: i18n.t("vscan-exclude-packages-short"),
                    value: yes_no(&i18n, s.spec.exclude_package_resources),
                    mono: false,
                });
                rows.push(SettingRow {
                    label: i18n.t("vscan-exclude-audit-short"),
                    value: yes_no(&i18n, s.spec.exclude_audit_events),
                    mono: false,
                });
                rows
            },
            limits: i18n.t_args(
                "vscan-limits",
                &BTreeMap::from([
                    ("concurrency".to_string(), s.limits.concurrency.to_string()),
                    (
                        "rate".to_string(),
                        if s.limits.max_per_second == 0 {
                            i18n.t("vscan-unlimited")
                        } else {
                            i18n.num(u64::from(s.limits.max_per_second))
                        },
                    ),
                    ("page".to_string(), s.limits.page_size.to_string()),
                ]),
            ),
            i18n,
        }
    }
}

/// What scan `s` skipped, one line per kind with a count (none when it
/// skipped nothing).
fn skipped_lines(i18n: &I18n, s: &ScanRecord) -> Vec<String> {
    let c = &s.counters;
    let mut out = Vec::new();
    if c.skipped_package > 0 {
        out.push(i18n.t_arg2(
            "vscan-skipped-packages",
            "n",
            c.skipped_package,
            "count",
            i18n.num(c.skipped_package),
        ));
    }
    if c.skipped_audit_events > 0 {
        out.push(i18n.t_arg2(
            "vscan-skipped-audit",
            "n",
            c.skipped_audit_events,
            "count",
            i18n.num(c.skipped_audit_events),
        ));
    }
    out
}

/// One issue of a failing resource.
pub(crate) struct FailureIssue {
    pub severity: String,
    pub tone: &'static str,
    pub code: String,
    pub path: String,
    pub message: String,
}

/// One failing resource.
pub(crate) struct FailureRow {
    pub reference: String,
    pub href: String,
    pub version: String,
    pub errors: String,
    pub error_n: u32,
    pub warnings: String,
    pub warning_n: u32,
    pub more: String,
    pub issues: Vec<FailureIssue>,
}

/// The drill-down list.
#[derive(Template)]
#[template(path = "partials/validation_scan_failures.html")]
pub(crate) struct FailuresFragment {
    pub i18n: I18n,
    pub id: String,
    pub base: String,
    pub poll: Option<String>,
    pub filter_type: String,
    pub filter_code: String,
    pub type_options: Vec<String>,
    pub code_options: Vec<String>,
    pub rows: Vec<FailureRow>,
    pub total_label: String,
    pub prev: Option<String>,
    pub next: Option<String>,
    pub csv: String,
    pub ndjson: String,
    pub clear: Option<String>,
}

impl FailuresFragment {
    /// The filter form's action: back to this page, scrolled to the list.
    fn filter_action(&self) -> String {
        format!("{}#vscan-failures", self.base)
    }
}

async fn failures_view(
    svc: &ScanService,
    i18n: I18n,
    rt: &RequestTenant,
    s: &ScanRecord,
    q: &ViewQuery,
) -> FailuresFragment {
    let filter = q.filter();
    let page = q.page.unwrap_or(1).max(1);
    let ep = endpoint_name(rt);
    let got = svc
        .failures(&ep, &s.id, &filter, (page - 1) * PAGE, PAGE)
        .await
        .unwrap_or_default();
    let base = data_href(rt, "/validation-scan");
    let editor = data_href(rt, "/editor");
    let rows = got
        .items
        .iter()
        .map(|f| {
            let kept = f.issues.len() as u32;
            let all = f.error_count + f.warning_count;
            FailureRow {
                reference: format!("{}/{}", f.resource_type, f.resource_id),
                href: format!(
                    "{editor}?type={}&id={}",
                    enc(&f.resource_type),
                    enc(&f.resource_id)
                ),
                version: f.version_id.clone().unwrap_or_default(),
                errors: i18n.num(u64::from(f.error_count)),
                error_n: f.error_count,
                warnings: i18n.num(u64::from(f.warning_count)),
                warning_n: f.warning_count,
                more: if all > kept {
                    i18n.t_arg(
                        "vscan-issues-more",
                        "count",
                        i18n.num(u64::from(all - kept)),
                    )
                } else {
                    String::new()
                },
                issues: f
                    .issues
                    .iter()
                    .map(|i| FailureIssue {
                        severity: i.severity.clone(),
                        tone: if i.is_error() { "danger" } else { "warn" },
                        code: i.code.clone(),
                        path: i.path.clone(),
                        message: i.message.clone(),
                    })
                    .collect(),
            }
        })
        .collect();
    let pages = got.total.div_ceil(PAGE).max(1);
    let mut codes: Vec<String> = s
        .counters
        .issues
        .values()
        .filter(|i| i.severity == "error" || i.severity == "fatal")
        .map(|i| i.code.clone())
        .collect();
    codes.sort();
    codes.dedup();
    let export = |fmt: &str| {
        let mut h = format!("/ui/validation-scan/{}/export?format={fmt}", enc(&s.id));
        if let Some(t) = &filter.resource_type {
            h.push_str(&format!("&type={}", enc(t)));
        }
        if let Some(c) = &filter.code {
            h.push_str(&format!("&code={}", enc(c)));
        }
        h
    };
    FailuresFragment {
        id: s.id.clone(),
        poll: s.state.is_live().then(|| {
            format!(
                "/ui/validation-scan/failures{}",
                query_string(&s.id, Tab::Failures, &filter, page)
            )
        }),
        filter_type: filter.resource_type.clone().unwrap_or_default(),
        filter_code: filter.code.clone().unwrap_or_default(),
        type_options: s
            .counters
            .by_type
            .iter()
            .filter(|(_, n)| n.invalid > 0)
            .map(|(t, _)| t.clone())
            .collect(),
        code_options: codes,
        rows,
        total_label: i18n.t_arg3(
            "vscan-failures-total",
            "total",
            i18n.num(got.total),
            "page",
            i18n.num(page),
            "pages",
            i18n.num(pages),
        ),
        prev: (page > 1).then(|| {
            format!(
                "{base}{}#vscan-failures",
                query_string(&s.id, Tab::Failures, &filter, page - 1)
            )
        }),
        next: (page < pages).then(|| {
            format!(
                "{base}{}#vscan-failures",
                query_string(&s.id, Tab::Failures, &filter, page + 1)
            )
        }),
        csv: export("csv"),
        ndjson: export("ndjson"),
        clear: (filter.resource_type.is_some() || filter.code.is_some()).then(|| {
            format!(
                "{base}{}#vscan-failures",
                query_string(&s.id, Tab::Failures, &FailureFilter::default(), 1)
            )
        }),
        base,
        i18n,
    }
}

/// One row of the scan history.
pub(crate) struct HistoryRow {
    pub href: String,
    pub when: String,
    pub state: String,
    pub tone: &'static str,
    pub verdict: String,
    pub current: bool,
}

/// A selectable type of the start form.
pub(crate) struct TypeOption {
    pub name: String,
    pub count: String,
}

#[derive(Template)]
#[template(path = "pages/validation-scan.html")]
struct ScanPage {
    status: Status,
    i18n: I18n,
    active_page: &'static str,
    available: bool,
    endpoint: String,
    can_run: bool,
    csrf: Option<String>,
    start_action: String,
    settings: Vec<SettingRow>,
    defaults: String,
    /// The server defaults as the speed-limit inputs' placeholders (G3-05).
    default_concurrency: String,
    default_rate: String,
    type_options: Vec<TypeOption>,
    types_total: String,
    types_unavailable: bool,
    active_scan: bool,
    error: String,
    status_html: String,
    failures_html: String,
    history: Vec<HistoryRow>,
    validate_href: String,
    settings_href: String,
    /// The result tab shown (`issues`, `types`, `failures`, `history`).
    tab: &'static str,
    /// One-line digest of the validator settings for the page head.
    settings_digest: Vec<String>,
}

fn can_run(rt: &RequestTenant) -> bool {
    rt.role >= ConsoleRole::Admin
}

async fn page(
    State(state): State<WebState>,
    locale: RequestLocale,
    rv: RequestVersion,
    rt: RequestTenant,
    Query(q): Query<ViewQuery>,
) -> Response {
    let i18n = I18n::new(locale);
    let ep = endpoint_name(&rt);
    let settings_href = match &rt.scope {
        Some(s) => s.href("/validation"),
        None => "/ui".to_string(),
    };
    let mut page = ScanPage {
        status: current_status(&state, rv.0, &rt),
        i18n: I18n::new(locale),
        active_page: "validation-scan",
        available: false,
        endpoint: ep.clone(),
        can_run: can_run(&rt),
        csrf: rt.csrf.clone(),
        start_action: "/ui/validation-scan/start".into(),
        settings: Vec::new(),
        defaults: String::new(),
        default_concurrency: String::new(),
        default_rate: String::new(),
        type_options: Vec::new(),
        types_total: String::new(),
        types_unavailable: false,
        active_scan: false,
        error: q.error.clone().unwrap_or_default(),
        status_html: String::new(),
        failures_html: String::new(),
        history: Vec::new(),
        validate_href: data_href(&rt, "/validate"),
        settings_href,
        tab: "issues",
        settings_digest: Vec::new(),
    };
    let Some(svc) = service() else {
        return render(page);
    };
    let Ok(preview) = svc.settings_preview(&ep) else {
        return render(page);
    };
    page.available = true;
    page.settings = settings_rows(&i18n, &preview);
    page.settings_digest = settings_digest(&i18n, &preview);
    let d = svc.config().defaults;
    page.default_concurrency = d.concurrency.to_string();
    page.default_rate = d.max_per_second.to_string();
    page.defaults = i18n.t_args(
        "vscan-limits",
        &BTreeMap::from([
            ("concurrency".to_string(), d.concurrency.to_string()),
            (
                "rate".to_string(),
                if d.max_per_second == 0 {
                    i18n.t("vscan-unlimited")
                } else {
                    i18n.num(u64::from(d.max_per_second))
                },
            ),
            ("page".to_string(), d.page_size.to_string()),
        ]),
    );
    match tokio::time::timeout(std::time::Duration::from_secs(5), svc.preview_types(&ep)).await {
        Ok(Ok(types)) => {
            let total: u64 = types.iter().map(|(_, n)| n).sum();
            page.types_total = i18n.t_arg("vscan-types-total", "total", i18n.num(total));
            page.type_options = types
                .into_iter()
                .map(|(name, n)| TypeOption {
                    name,
                    count: i18n.num(n),
                })
                .collect();
        }
        _ => page.types_unavailable = true,
    }
    let scans = svc.list(&ep, 20).await.unwrap_or_default();
    page.active_scan = scans.iter().any(|s| s.state.is_active());
    let selected = match &q.scan {
        Some(id) => scans.iter().find(|s| &s.id == id).cloned(),
        None => scans.first().cloned(),
    };
    let base = data_href(&rt, "/validation-scan");
    page.history = scans
        .iter()
        .map(|s| {
            let tone = look(s.state);
            HistoryRow {
                href: format!("{base}?scan={}", enc(&s.id)),
                when: when(Some(s.created_at)),
                state: i18n.t(&format!("vscan-state-{}", s.state.as_str())),
                tone,
                verdict: i18n.t_arg2(
                    "vscan-history-verdict",
                    "invalid",
                    i18n.num(s.counters.invalid),
                    "total",
                    i18n.num(s.counters.scanned),
                ),
                current: selected.as_ref().is_some_and(|x| x.id == s.id),
            }
        })
        .collect();
    if let Some(s) = selected {
        let frag = StatusFragment::new(I18n::new(locale), &rt, &s, &q, page.can_run);
        page.status_html = frag.render().unwrap_or_default();
        if q.tab() == Tab::Failures {
            page.failures_html = failures_view(&svc, I18n::new(locale), &rt, &s, &q)
                .await
                .render()
                .unwrap_or_default();
        }
        page.tab = q.tab().as_str();
    }
    render(page)
}

async fn status_fragment(
    locale: RequestLocale,
    rt: RequestTenant,
    headers: axum::http::HeaderMap,
    Query(q): Query<ViewQuery>,
) -> Response {
    let (Some(svc), Some(id)) = (service(), q.scan.clone()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match svc.get_for(&endpoint_name(&rt), &id).await {
        Ok(s) => {
            let mut r = render(StatusFragment::new(
                I18n::new(locale),
                &rt,
                &s,
                &q,
                can_run(&rt),
            ));
            // Only a live scan's page polls. The first poll that finds it
            // stopped (finished, paused) reloads the page once, so the
            // start form, the history and the failure list catch up too.
            if !s.state.is_live() && headers.contains_key("hx-request") {
                r.headers_mut()
                    .insert("hx-refresh", HeaderValue::from_static("true"));
            }
            r
        }
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn failures_fragment(
    locale: RequestLocale,
    rt: RequestTenant,
    Query(q): Query<ViewQuery>,
) -> Response {
    let (Some(svc), Some(id)) = (service(), q.scan.clone()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match svc.get_for(&endpoint_name(&rt), &id).await {
        Ok(s) => render(failures_view(&svc, I18n::new(locale), &rt, &s, &q).await),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Back to the page, with an error notice when `e` is set.
fn back(rt: &RequestTenant, scan: Option<&str>, e: Option<ScanError>) -> Response {
    let mut href = data_href(rt, "/validation-scan");
    let mut sep = '?';
    if let Some(id) = scan {
        href.push_str(&format!("?scan={}", enc(id)));
        sep = '&';
    }
    if let Some(e) = e {
        href.push_str(&format!("{sep}error={}", enc(&e.to_string())));
    }
    Redirect::to(&href).into_response()
}

fn forbidden(i18n: &I18n) -> Response {
    (
        StatusCode::FORBIDDEN,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        i18n.t("vscan-needs-admin"),
    )
        .into_response()
}

async fn start(locale: RequestLocale, rt: RequestTenant, body: Bytes) -> Response {
    let i18n = I18n::new(locale);
    if !can_run(&rt) {
        return forbidden(&i18n);
    }
    let Some(svc) = service() else {
        return (StatusCode::SERVICE_UNAVAILABLE, i18n.t("vscan-unavailable")).into_response();
    };
    let mut spec = ScanSpec::default();
    // The form marks that it carries the exclusion checkboxes, so an
    // unchecked (absent) box means "off"; without the marker the defaults
    // stay.
    let mut has_excludes = false;
    let (mut ex_packages, mut ex_audit) = (false, false);
    for (k, v) in form_urlencoded::parse(&body) {
        let v = v.trim();
        match k.as_ref() {
            "excludes" => has_excludes = true,
            "exclude_packages" => ex_packages = true,
            "exclude_audit" => ex_audit = true,
            "type" if !v.is_empty() => spec.resource_types.push(v.to_string()),
            "types" => spec.resource_types.extend(
                v.split([',', ' ', '\n'])
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(str::to_string),
            ),
            "concurrency" => spec.concurrency = v.parse().ok(),
            "max_per_second" => spec.max_per_second = v.parse().ok(),
            _ => {}
        }
    }
    if has_excludes {
        spec.exclude_package_resources = ex_packages;
        spec.exclude_audit_events = ex_audit;
    }
    let actor = rt
        .signed_in
        .as_ref()
        .map(|p| p.subject.clone())
        .or_else(|| rt.admin_user.as_ref().map(|a| format!("admin:{a}")))
        .unwrap_or_else(|| "console".into());
    match svc.start(&endpoint_name(&rt), spec, Some(&actor)).await {
        Ok(s) => back(&rt, Some(&s.id), None),
        Err(e) => back(&rt, None, Some(e)),
    }
}

async fn action(
    locale: RequestLocale,
    rt: RequestTenant,
    Path((id, action)): Path<(String, String)>,
) -> Response {
    let i18n = I18n::new(locale);
    if !can_run(&rt) {
        return forbidden(&i18n);
    }
    let Some(svc) = service() else {
        return (StatusCode::SERVICE_UNAVAILABLE, i18n.t("vscan-unavailable")).into_response();
    };
    let ep = endpoint_name(&rt);
    let r = match action.as_str() {
        "pause" => svc.pause(&ep, &id).await,
        "resume" => svc.resume(&ep, &id).await,
        "cancel" => svc.cancel(&ep, &id).await,
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    back(&rt, Some(&id), r.err())
}

async fn export_file(
    rt: RequestTenant,
    Path(id): Path<String>,
    Query(q): Query<ExportQuery>,
) -> Response {
    let Some(svc) = service() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let filter = ViewQuery {
        resource_type: q.resource_type.clone(),
        code: q.code.clone(),
        ..Default::default()
    }
    .filter();
    let rows = match svc.all_failures(&endpoint_name(&rt), &id, &filter).await {
        Ok(r) => r,
        Err(_) => return StatusCode::NOT_FOUND.into_response(),
    };
    let (body, ctype, ext) = if q.format.as_deref() == Some("ndjson") {
        (export::ndjson(&rows), "application/x-ndjson", "ndjson")
    } else {
        (export::csv(&rows), "text/csv; charset=utf-8", "csv")
    };
    let mut r = (StatusCode::OK, body).into_response();
    r.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    if let Ok(v) = HeaderValue::from_str(&format!(
        "attachment; filename=\"validation-scan-{}.{ext}\"",
        id.chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect::<String>()
    )) {
        r.headers_mut().insert(header::CONTENT_DISPOSITION, v);
    }
    r
}

/// Query of the download.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct ExportQuery {
    #[serde(default)]
    format: Option<String>,
    #[serde(default, rename = "type")]
    resource_type: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

/// The enforce hint of the endpoint validation settings
/// (`partials/manager/section-validation.html`): the newest finished scan.
pub(crate) struct EnforceHint {
    /// "Last scan: N invalid of M (date)", or "No scan yet".
    pub text: String,
    /// `ok`, `danger` or `muted`.
    pub tone: &'static str,
    /// The scan page of this endpoint.
    pub href: String,
}

/// The hint for endpoint `name`; `None` without the scan service.
pub(crate) async fn enforce_hint(i18n: &I18n, name: &str) -> Option<EnforceHint> {
    let svc = service()?;
    let href = format!("/ui/e/{name}/data/validation-scan");
    let last = svc.last_completed(name).await.ok()?;
    Some(match last {
        Some(s) => EnforceHint {
            text: i18n.t_args(
                "vscan-hint-last",
                &BTreeMap::from([
                    ("invalid".to_string(), i18n.num(s.counters.invalid)),
                    ("total".to_string(), i18n.num(s.counters.scanned)),
                    (
                        "date".to_string(),
                        s.finished_at
                            .map(|t| t.format("%Y-%m-%d").to_string())
                            .unwrap_or_default(),
                    ),
                ]),
            ),
            tone: if s.counters.invalid == 0 {
                "ok"
            } else {
                "danger"
            },
            href,
        },
        None => EnforceHint {
            text: i18n.t("vscan-hint-none"),
            tone: "muted",
            href,
        },
    })
}

#[derive(Template)]
#[template(path = "partials/validation_scan_hint.html")]
struct HintFragment {
    i18n: I18n,
    hint: EnforceHint,
}

impl HintFragment {
    /// The alert tone: ok / danger as the verdict says, info otherwise.
    fn tone(&self) -> &'static str {
        match self.hint.tone {
            "ok" => "ok",
            "danger" => "danger",
            _ => "info",
        }
    }
}

/// `GET /ui/validation-scan/hint`: the endpoint validation page's enforce
/// hint (loaded by htmx; the page carries a plain link without it).
async fn hint_fragment(locale: RequestLocale, rt: RequestTenant) -> Response {
    let i18n = I18n::new(locale);
    match enforce_hint(&i18n, &endpoint_name(&rt)).await {
        Some(hint) => render(HintFragment { i18n, hint }),
        None => StatusCode::NO_CONTENT.into_response(),
    }
}

/// Scans queued or running on any endpoint (the topbar activity chip).
pub(crate) async fn live_count() -> u32 {
    match service() {
        Some(s) => s.live_count().await as u32,
        None => 0,
    }
}
