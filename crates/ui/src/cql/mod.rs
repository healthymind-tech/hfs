//! CQL logic console (`/ui/cql…`): the CQL content of an endpoint's
//! implementation guides made readable.
//!
//! * `/ui/cql` — content map: Library / Measure / PlanDefinition /
//!   ActivityDefinition, filterable by text, type and installed package,
//!   with their relationship graph.
//! * `/ui/cql/library/{id}` — the CQL source (highlighted), its
//!   declarations (value sets and codes linking into the terminology
//!   console), and — from ELM — the define dependency graph and the logic
//!   tree of each define, fetched as JSON from
//!   `/ui/cql/library/{id}/analysis`.
//! * `/ui/cql/measure/{id}` — groups and populations with their criteria
//!   linked to the defines.
//! * `/ui/cql/plan/{id}` — the action tree with applicability conditions
//!   and dynamic values linked to the defines.
//!
//! ELM comes from `application/elm+json` in `Library.content` when the
//! library carries it, else from the CQL engine sidecar (`HFS_CQL_ENGINE_URL`,
//! [`engine`]), which compiles the library together with the libraries it
//! includes, resolved on the same endpoint. Without either the page shows
//! the source and declarations only.
//!
//! Every read goes through the endpoint's own FHIR API with the caller's
//! credentials (the conformance source's self-calls), so the console's
//! read permission and the API's authorization both apply.

pub(crate) mod artifacts;
pub(crate) mod elm;
pub mod engine;
pub(crate) mod layout;
pub(crate) mod logic;
pub(crate) mod source;

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::sync::Arc;

use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use helios_fhir::FhirVersion;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::i18n::{I18n, RequestLocale};
use crate::{RequestTenant, RequestVersion, WebState, current_status, render, render_not_found};
use artifacts::{Artifact, Filter, Linked, MeasureView, PlanView, Resolver, TYPES};
use source::{CQL_TYPE, ELM_JSON_TYPE, Outline, SourceLine};

pub use engine::set_cql_engine_url;

/// Libraries one compile may pull in through includes.
const MAX_COMPILE_LIBRARIES: usize = 80;
/// Rows of the content-map table.
const MAX_ROWS: usize = 2000;

pub(crate) fn routes() -> Router<WebState> {
    Router::new()
        .route("/ui/cql", get(map_page))
        .route("/ui/cql/library/{id}", get(library_page))
        .route("/ui/cql/library/{id}/analysis", get(library_analysis))
        .route("/ui/cql/measure/{id}", get(measure_page))
        .route("/ui/cql/plan/{id}", get(plan_page))
}

/// The terminology console's value-set browser filtered to `url`, when the
/// console is installed.
pub(crate) fn valueset_href(url: &str) -> Option<String> {
    crate::terminology_console::installed().then(|| {
        let q: String = form_urlencoded::Serializer::new(String::new())
            .append_pair("url", url)
            .finish();
        format!("/ui/terminology/value-sets?{q}")
    })
}

/// The terminology console's concept (`$lookup`) page for `system|code`.
pub(crate) fn code_href(system: &str, code: &str) -> Option<String> {
    crate::terminology_console::installed().then(|| {
        let q: String = form_urlencoded::Serializer::new(String::new())
            .append_pair("system", system)
            .append_pair("code", code)
            .finish();
        format!("/ui/terminology/concepts?{q}")
    })
}

fn editor_href(resource_type: &str, id: &str) -> String {
    format!("/ui/editor?type={resource_type}&id={id}")
}

// ---------------------------------------------------------------- loading

/// Every artifact of the four types (`_elements`-trimmed), and the first
/// failure when a type could not be listed completely.
async fn load_artifacts(
    state: &WebState,
    version: FhirVersion,
    tenant: &str,
) -> (Vec<Artifact>, Option<String>) {
    let fetch = |t: &'static str| async move {
        let params = vec![(
            "_elements".to_string(),
            artifacts::LIST_ELEMENTS.to_string(),
        )];
        let mut out = Vec::new();
        let mut offset = 0;
        for _ in 0..40 {
            let page = state
                .conformance
                .search_page(t, &params, 500, offset, version, tenant)
                .await?;
            let n = page.resources.len();
            out.extend(
                page.resources
                    .iter()
                    .filter_map(|r| artifacts::summarize(t, r)),
            );
            offset += n;
            if !page.has_next || n == 0 {
                break;
            }
        }
        Ok::<_, String>(out)
    };
    let ((a, b), (c, d)) = futures_lite::future::zip(
        futures_lite::future::zip(fetch(TYPES[0]), fetch(TYPES[1])),
        futures_lite::future::zip(fetch(TYPES[2]), fetch(TYPES[3])),
    )
    .await;
    let mut all = Vec::new();
    let mut error = None;
    for r in [a, b, c, d] {
        match r {
            Ok(list) => all.extend(list),
            Err(e) => {
                tracing::warn!("CQL console artifact listing failed: {e}");
                error.get_or_insert(e);
            }
        }
    }
    (all, error)
}

/// `name#version` (or `name|version`) of the package filter, validated as
/// the package pages validate it.
fn parse_package(raw: &str) -> Option<(String, String)> {
    let (name, version) = raw.split_once(['#', '|'])?;
    let safe = |s: &str, extra: &[u8]| {
        !s.is_empty()
            && s.len() <= 214
            && s.as_bytes()[0].is_ascii_alphanumeric()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
    };
    (safe(name, b".-_") && safe(version, b".-+_")).then(|| (name.to_string(), version.to_string()))
}

// ---------------------------------------------------------------- map page

#[derive(Debug, Default, Deserialize)]
pub(crate) struct MapQuery {
    q: Option<String>,
    #[serde(rename = "type")]
    resource_type: Option<String>,
    package: Option<String>,
}

/// One row of the content map.
pub(crate) struct MapRow {
    resource_type: &'static str,
    id: String,
    name: String,
    title: Option<String>,
    canonical: Option<String>,
    status: String,
    status_class: &'static str,
    kind_code: Option<String>,
    href: String,
    deps: usize,
}

/// Count of one type, for the type filter.
pub(crate) struct TypeCount {
    name: &'static str,
    count: usize,
}

#[derive(Template)]
#[template(path = "pages/cql.html")]
pub(crate) struct MapPage {
    status: crate::Status,
    i18n: I18n,
    active_page: &'static str,
    q: String,
    type_filter: String,
    package: String,
    package_error: Option<String>,
    degraded: Option<String>,
    counts: Vec<TypeCount>,
    total: usize,
    rows: Vec<MapRow>,
    rows_truncated: bool,
    graph_json: Option<String>,
    graph_too_big: bool,
    engine: bool,
}

impl MapPage {
    /// The type filter's options for the list toolbar: all types, then
    /// each type with its count.
    fn type_options(&self) -> Vec<helios_ui_chrome::ds::Opt> {
        let mut v = vec![
            helios_ui_chrome::ds::Opt::new(
                "",
                self.i18n
                    .t_arg("cql-filter-type-all", "count", self.i18n.num(self.total)),
            )
            .selected(self.type_filter.is_empty()),
        ];
        v.extend(self.counts.iter().map(|c| {
            helios_ui_chrome::ds::Opt::new(
                c.name,
                format!("{} ({})", c.name, self.i18n.num(c.count)),
            )
            .selected(self.type_filter == c.name)
        }));
        v
    }

    /// "1" when the package filter is set (opens "Filters" with a count).
    fn more_count(&self) -> String {
        if self.package.is_empty() {
            String::new()
        } else {
            "1".to_string()
        }
    }
}

async fn map_page(
    State(state): State<WebState>,
    locale: RequestLocale,
    rv: RequestVersion,
    rt: RequestTenant,
    Query(query): Query<MapQuery>,
) -> Response {
    let i18n = I18n::new(locale);
    let (all, degraded) = load_artifacts(&state, rv.0, &rt.id).await;
    let type_filter = query
        .resource_type
        .filter(|t| TYPES.contains(&t.as_str()))
        .unwrap_or_default();
    let package_raw = query.package.unwrap_or_default().trim().to_string();
    let mut package_error = None;
    let package = if package_raw.is_empty() {
        None
    } else if let Some((name, version)) = parse_package(&package_raw) {
        match state
            .conformance
            .package_resources(&name, &version, &rt.id)
            .await
        {
            Ok(list) => {
                let mut set = BTreeSet::new();
                for r in list {
                    if let Some(u) = &r.url {
                        set.insert(u.clone());
                        if let Some(v) = &r.version {
                            set.insert(format!("{u}|{v}"));
                        }
                    }
                    if let Some(id) = &r.id {
                        set.insert(format!("{}/{id}", r.resource_type));
                    }
                }
                Some(set)
            }
            Err(e) => {
                tracing::info!("CQL console package filter unavailable: {e}");
                package_error = Some(i18n.t("cql-package-unavailable"));
                None
            }
        }
    } else {
        package_error = Some(i18n.t("cql-package-invalid"));
        None
    };
    let filter = Filter {
        q: query.q.clone().unwrap_or_default(),
        resource_type: (!type_filter.is_empty()).then(|| type_filter.clone()),
        package,
    };
    let counts = TYPES
        .iter()
        .map(|t| TypeCount {
            name: t,
            count: all.iter().filter(|a| a.resource_type == *t).count(),
        })
        .collect();
    let mut shown: Vec<&Artifact> = all.iter().filter(|a| filter.keeps(a)).collect();
    shown.sort_by(|a, b| {
        TYPES
            .iter()
            .position(|t| *t == a.resource_type)
            .cmp(&TYPES.iter().position(|t| *t == b.resource_type))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    let graph = artifacts::relationship_graph(&shown, &all);
    let graph_too_big = graph.is_none() && !shown.is_empty();
    let graph_json = graph
        .filter(|g| !g.nodes.is_empty())
        .and_then(|g| serde_json::to_string(&g).ok());
    let rows_truncated = shown.len() > MAX_ROWS;
    let rows = shown
        .iter()
        .take(MAX_ROWS)
        .map(|a| MapRow {
            resource_type: a.resource_type,
            id: a.id.clone(),
            name: a.name.clone(),
            title: a.title.clone().filter(|t| *t != a.name),
            canonical: a.url.as_ref().map(|_| a.canonical()),
            status_class: crate::status_tag_class(&a.status),
            status: a.status.clone(),
            kind_code: a.kind_code.clone(),
            href: a.href.clone(),
            deps: a.deps.len(),
        })
        .collect();
    render(MapPage {
        status: current_status(&state, rv.0, &rt),
        i18n,
        active_page: "cql",
        q: query.q.unwrap_or_default(),
        type_filter,
        package: package_raw,
        package_error,
        degraded,
        counts,
        total: all.len(),
        rows,
        rows_truncated,
        graph_json,
        graph_too_big,
        engine: engine::engine_url().is_some(),
    })
}

// ---------------------------------------------------------------- library page

/// A declaration row of the Library page.
pub(crate) struct DeclRow {
    name: String,
    value: String,
    detail: Option<String>,
    href: Option<String>,
}

/// An include with the Library it resolves to on this endpoint.
pub(crate) struct IncludeRow {
    name: String,
    version: Option<String>,
    alias: Option<String>,
    href: Option<String>,
}

#[derive(Template)]
#[template(path = "pages/cql-library.html")]
pub(crate) struct LibraryPage {
    status: crate::Status,
    i18n: I18n,
    active_page: &'static str,
    name: String,
    title: Option<String>,
    url: Option<String>,
    version: Option<String>,
    lib_status: String,
    status_class: &'static str,
    description: Option<String>,
    editor_href: String,
    has_cql: bool,
    lines: Vec<SourceLine>,
    /// `embedded`, `engine` or `none`.
    elm_mode: &'static str,
    usings: Vec<String>,
    includes: Vec<IncludeRow>,
    codesystems: Vec<DeclRow>,
    valuesets: Vec<DeclRow>,
    codes: Vec<DeclRow>,
    parameters: Vec<DeclRow>,
    used_by: Vec<Linked>,
    define: String,
    analysis_url: String,
    degraded: Option<String>,
}

impl LibraryPage {
    /// The head's lede: the library title, or the generic sentence.
    fn lede(&self) -> String {
        match &self.title {
            Some(t) => t.clone(),
            None => self.i18n.t("cql-library-lede"),
        }
    }

    /// The declaration tables' columns (G7-05): Name | Value | Detail | action.
    fn decl_cols(&self) -> Vec<helios_ui_chrome::ds::Col> {
        use helios_ui_chrome::ds::Col;
        vec![
            Col::new(self.i18n.t("cql-decl-col-name")),
            Col::new(self.i18n.t("cql-decl-col-value")),
            Col::new(self.i18n.t("cql-decl-col-detail")),
            Col::actions(self.i18n.t("cql-decl-col-detail")),
        ]
    }
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct LibraryQuery {
    define: Option<String>,
}

fn decl_rows(o: &Outline) -> (Vec<DeclRow>, Vec<DeclRow>, Vec<DeclRow>, Vec<DeclRow>) {
    let codesystems = o
        .codesystems
        .iter()
        .map(|c| DeclRow {
            name: c.name.clone(),
            value: c.url.clone(),
            detail: c.version.clone(),
            href: None,
        })
        .collect();
    let valuesets = o
        .valuesets
        .iter()
        .map(|v| DeclRow {
            name: v.name.clone(),
            value: v.url.clone(),
            detail: v.version.clone(),
            href: valueset_href(&v.url),
        })
        .collect();
    let codes = o
        .codes
        .iter()
        .map(|c| DeclRow {
            name: c.name.clone(),
            value: c.code.clone(),
            detail: Some(match (&c.system_url, &c.display) {
                (Some(u), Some(d)) => format!("{u} · {d}"),
                (Some(u), None) => u.clone(),
                (None, Some(d)) => format!("{} · {d}", c.system_name),
                (None, None) => c.system_name.clone(),
            }),
            href: c.system_url.as_deref().and_then(|s| code_href(s, &c.code)),
        })
        .collect();
    let parameters = o
        .parameters
        .iter()
        .map(|p| DeclRow {
            name: p.name.clone(),
            value: p.type_text.clone().unwrap_or_default(),
            detail: p.default_text.clone(),
            href: None,
        })
        .collect();
    (codesystems, valuesets, codes, parameters)
}

fn str_of<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str).filter(|s| !s.is_empty())
}

/// Finds the Library an include names: by name (and version when given)
/// among the endpoint's libraries.
fn include_target<'a>(
    all: &'a [Artifact],
    name: &str,
    version: Option<&str>,
) -> Option<&'a Artifact> {
    let libs = || {
        all.iter().filter(move |a| {
            a.resource_type == "Library"
                && (a.name == name
                    || a.url
                        .as_deref()
                        .is_some_and(|u| u.rsplit('/').next() == Some(name)))
        })
    };
    version
        .and_then(|v| libs().find(|a| a.version.as_deref() == Some(v)))
        .or_else(|| libs().max_by(|a, b| a.version.cmp(&b.version)))
}

async fn library_page(
    State(state): State<WebState>,
    Path(id): Path<String>,
    locale: RequestLocale,
    rv: RequestVersion,
    rt: RequestTenant,
    Query(query): Query<LibraryQuery>,
) -> Response {
    let i18n = I18n::new(locale);
    let status = current_status(&state, rv.0, &rt);
    let back = i18n.t("cql-back");
    if !artifacts::valid_id(&id) {
        return render_not_found(status, i18n, "cql", "/ui/cql", back);
    }
    let library = match state
        .conformance
        .read_resource("Library", &id, rv.0, &rt.id)
        .await
    {
        Ok(l) => l,
        Err(e) => {
            tracing::info!("CQL console: Library/{id} not readable: {e}");
            return render_not_found(status, i18n, "cql", "/ui/cql", back);
        }
    };
    let (all, degraded) = load_artifacts(&state, rv.0, &rt.id).await;
    let cql = source::attachment_text(&library, CQL_TYPE);
    let outline = cql.as_deref().map(source::outline).unwrap_or_default();
    let (codesystems, valuesets, codes, parameters) = decl_rows(&outline);
    let includes = outline
        .includes
        .iter()
        .map(|i| IncludeRow {
            href: include_target(&all, &i.name, i.version.as_deref()).map(|a| a.href.clone()),
            name: i.name.clone(),
            version: i.version.clone(),
            alias: i.alias.clone(),
        })
        .collect();
    let elm_mode = if source::has_attachment(&library, ELM_JSON_TYPE) {
        "embedded"
    } else if engine::engine_url().is_some() && cql.is_some() {
        "engine"
    } else {
        "none"
    };
    let me = artifacts::summarize("Library", &library);
    let used_by = match &me {
        Some(me) => {
            let resolver = Resolver::new(&all);
            let mut users: Vec<Linked> = all
                .iter()
                .filter(|a| a.node_id() != me.node_id())
                .filter(|a| {
                    a.deps.iter().any(|(_, c)| {
                        resolver
                            .resolve(c)
                            .is_some_and(|t| t.node_id() == me.node_id())
                    })
                })
                .map(|a| Linked {
                    canonical: format!("{}/{}", a.resource_type, a.id),
                    label: a.title.clone().unwrap_or_else(|| a.name.clone()),
                    href: Some(a.href.clone()),
                })
                .collect();
            users.sort_by(|a, b| a.canonical.cmp(&b.canonical));
            users.truncate(200);
            users
        }
        None => Vec::new(),
    };
    let name = str_of(&library, "name").unwrap_or(&id).to_string();
    render(LibraryPage {
        status,
        i18n,
        active_page: "cql",
        editor_href: editor_href("Library", &id),
        analysis_url: format!("/ui/cql/library/{id}/analysis"),
        title: str_of(&library, "title")
            .map(str::to_string)
            .filter(|t| *t != name),
        url: str_of(&library, "url").map(str::to_string),
        version: str_of(&library, "version").map(str::to_string),
        lib_status: str_of(&library, "status").unwrap_or("").to_string(),
        status_class: crate::status_tag_class(str_of(&library, "status").unwrap_or("")),
        description: str_of(&library, "description").map(|d| source::truncate(d, 1200)),
        name,
        has_cql: cql.is_some(),
        lines: cql.as_deref().map(source::highlight).unwrap_or_default(),
        elm_mode,
        usings: outline
            .usings
            .iter()
            .map(|u| match &u.version {
                Some(v) => format!("{} {v}", u.model),
                None => u.model.clone(),
            })
            .collect(),
        includes,
        codesystems,
        valuesets,
        codes,
        parameters,
        used_by,
        define: query.define.unwrap_or_default(),
        degraded,
    })
}

// ---------------------------------------------------------------- analysis

/// The JSON the Library page renders its graph and trees from.
#[derive(Debug, Default, Serialize)]
pub(crate) struct AnalysisResponse {
    /// `ok`, `unavailable` or `error`.
    status: &'static str,
    /// `embedded` or `engine` (when `ok`).
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<&'static str>,
    /// Why ELM is unavailable: `engine-not-configured`, `no-cql`.
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    /// Details of an error (engine failures), English.
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    errors: Vec<String>,
    missing: Vec<String>,
    cached: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    analysis: Option<elm::Analysis>,
}

fn json_response(status: StatusCode, body: &AnalysisResponse) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

/// The CQL of the libraries `main` includes, transitively, resolved on the
/// endpoint: `(include name, cql)` pairs (main first) and the includes
/// that could not be found.
async fn resolve_includes(
    state: &WebState,
    version: FhirVersion,
    tenant: &str,
    main_name: &str,
    main_cql: &str,
    main_library: &Value,
) -> (Vec<(String, String)>, Vec<String>) {
    let mut libraries = vec![(main_name.to_string(), main_cql.to_string())];
    let mut missing = Vec::new();
    let mut seen: HashSet<String> = [main_name.to_string()].into();
    // (name, version, the including Library resource's relatedArtifact
    // canonicals)
    let related = |lib: &Value| -> Vec<String> {
        lib.get("relatedArtifact")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|ra| ra.get("resource").and_then(Value::as_str))
            .filter(|r| r.contains("/Library/"))
            .map(str::to_string)
            .collect()
    };
    let mut queue: VecDeque<(String, Option<String>, Vec<String>)> = source::outline(main_cql)
        .includes
        .into_iter()
        .map(|i| (i.name, i.version, related(main_library)))
        .collect();
    while let Some((name, want_version, hints)) = queue.pop_front() {
        if !seen.insert(name.clone()) {
            continue;
        }
        if libraries.len() >= MAX_COMPILE_LIBRARIES {
            missing.push(name);
            continue;
        }
        let found = find_library(
            state,
            version,
            tenant,
            &name,
            want_version.as_deref(),
            &hints,
        )
        .await;
        let Some((lib, cql)) = found.and_then(|lib| {
            let cql = source::attachment_text(&lib, CQL_TYPE)?;
            Some((lib, cql))
        }) else {
            missing.push(match &want_version {
                Some(v) => format!("{name} {v}"),
                None => name,
            });
            continue;
        };
        for inc in source::outline(&cql).includes {
            if !seen.contains(&inc.name) {
                queue.push_back((inc.name, inc.version, related(&lib)));
            }
        }
        libraries.push((name, cql));
    }
    (libraries, missing)
}

/// One Library by include name: through a matching `relatedArtifact`
/// canonical first, else by `name` search (exact name, wanted version
/// preferred, else the highest).
async fn find_library(
    state: &WebState,
    version: FhirVersion,
    tenant: &str,
    name: &str,
    want: Option<&str>,
    hints: &[String],
) -> Option<Value> {
    let pick = |resources: Vec<Value>| -> Option<Value> {
        let matching: Vec<Value> = resources
            .into_iter()
            .filter(|r| {
                str_of(r, "name") == Some(name)
                    || str_of(r, "url").is_some_and(|u| u.rsplit('/').next() == Some(name))
            })
            .filter(|r| source::has_attachment(r, CQL_TYPE))
            .collect();
        let exact = want.and_then(|w| {
            matching
                .iter()
                .find(|r| str_of(r, "version") == Some(w))
                .cloned()
        });
        exact.or_else(|| {
            matching
                .into_iter()
                .max_by(|a, b| str_of(a, "version").cmp(&str_of(b, "version")))
        })
    };
    for hint in hints {
        let (url, _) = artifacts::split_canonical(hint);
        if url.rsplit('/').next() != Some(name) {
            continue;
        }
        let params = vec![("url".to_string(), url.to_string())];
        if let Ok(page) = state
            .conformance
            .search_page("Library", &params, 20, 0, version, tenant)
            .await
            && let Some(found) = pick(page.resources)
        {
            return Some(found);
        }
    }
    let params = vec![("name".to_string(), name.to_string())];
    let page = state
        .conformance
        .search_page("Library", &params, 50, 0, version, tenant)
        .await
        .ok()?;
    pick(page.resources)
}

async fn library_analysis(
    State(state): State<WebState>,
    Path(id): Path<String>,
    rv: RequestVersion,
    rt: RequestTenant,
) -> Response {
    if !artifacts::valid_id(&id) {
        return json_response(
            StatusCode::NOT_FOUND,
            &AnalysisResponse {
                status: "error",
                message: Some("not found".into()),
                ..AnalysisResponse::default()
            },
        );
    }
    let library = match state
        .conformance
        .read_resource("Library", &id, rv.0, &rt.id)
        .await
    {
        Ok(l) => l,
        Err(_) => {
            return json_response(
                StatusCode::NOT_FOUND,
                &AnalysisResponse {
                    status: "error",
                    message: Some("not found".into()),
                    ..AnalysisResponse::default()
                },
            );
        }
    };
    let response = analyse_library(&state, rv.0, &rt.id, &library).await;
    json_response(StatusCode::OK, &response)
}

pub(crate) async fn analyse_library(
    state: &WebState,
    version: FhirVersion,
    tenant: &str,
    library: &Value,
) -> AnalysisResponse {
    let cql = source::attachment_text(library, CQL_TYPE);
    let outline = cql.as_deref().map(source::outline);
    // 1. ELM published with the library.
    if let Some(text) = source::attachment_text(library, ELM_JSON_TYPE) {
        match serde_json::from_str::<Value>(&text) {
            Ok(elm) if elm::library_of(&elm).is_some() => {
                let analysis = elm::analyse(&elm, cql.as_deref(), outline.as_ref());
                return AnalysisResponse {
                    status: "ok",
                    source: Some("embedded"),
                    errors: elm::elm_errors(&elm),
                    analysis: Some(analysis),
                    ..AnalysisResponse::default()
                };
            }
            _ => {
                if cql.is_none() {
                    return AnalysisResponse {
                        status: "error",
                        message: Some("the library's application/elm+json is not ELM".into()),
                        ..AnalysisResponse::default()
                    };
                }
            }
        }
    }
    let Some(cql) = cql else {
        return AnalysisResponse {
            status: "unavailable",
            reason: Some("no-cql"),
            ..AnalysisResponse::default()
        };
    };
    // 2. Compiled by the engine sidecar.
    let Some(engine_url) = engine::engine_url() else {
        return AnalysisResponse {
            status: "unavailable",
            reason: Some("engine-not-configured"),
            ..AnalysisResponse::default()
        };
    };
    let outline = outline.unwrap_or_default();
    let main_name = outline
        .library
        .clone()
        .or_else(|| str_of(library, "name").map(str::to_string))
        .unwrap_or_else(|| "Main".to_string());
    let key = engine::CacheKey {
        tenant: tenant.to_string(),
        fhir_version: version.as_str().to_string(),
        url: str_of(library, "url")
            .map(str::to_string)
            .unwrap_or_else(|| format!("Library/{}", str_of(library, "id").unwrap_or(""))),
        version: str_of(library, "version").unwrap_or("").to_string(),
        hash: engine::content_hash(&cql),
    };
    let (compiled, cached) = match engine::cached(&key) {
        Some(c) => (c, true),
        None => {
            let (libraries, missing) =
                resolve_includes(state, version, tenant, &main_name, &cql, library).await;
            match engine::compile(&engine_url, &libraries, &main_name).await {
                Ok((elm, errors)) => {
                    let size = serde_json::to_vec(&elm)
                        .map(|v| v.len())
                        .unwrap_or(usize::MAX);
                    let compiled = Arc::new(engine::Compiled {
                        elm,
                        errors,
                        missing,
                    });
                    engine::store(key, compiled.clone(), size);
                    (compiled, false)
                }
                Err(message) => {
                    tracing::warn!("CQL engine compile of {main_name} failed: {message}");
                    return AnalysisResponse {
                        status: "error",
                        reason: Some("engine-failed"),
                        message: Some(message),
                        missing,
                        ..AnalysisResponse::default()
                    };
                }
            }
        }
    };
    let analysis = elm::analyse(&compiled.elm, Some(&cql), Some(&outline));
    AnalysisResponse {
        status: "ok",
        source: Some("engine"),
        errors: compiled.errors.clone(),
        missing: compiled.missing.clone(),
        cached,
        analysis: Some(analysis),
        ..AnalysisResponse::default()
    }
}

// ---------------------------------------------------------------- measure / plan

#[derive(Template)]
#[template(path = "pages/cql-measure.html")]
pub(crate) struct MeasurePage {
    status: crate::Status,
    i18n: I18n,
    active_page: &'static str,
    view: MeasureView,
    status_class: &'static str,
    editor_href: String,
    degraded: Option<String>,
}

impl MeasurePage {
    fn population_cols(&self) -> Vec<helios_ui_chrome::ds::Col> {
        use helios_ui_chrome::ds::Col;
        vec![
            Col::new(self.i18n.t("cql-measure-population")),
            Col::new(self.i18n.t("cql-measure-criteria")),
            Col::new(self.i18n.t("cql-field-description")),
        ]
    }

    fn supplemental_cols(&self) -> Vec<helios_ui_chrome::ds::Col> {
        use helios_ui_chrome::ds::Col;
        vec![
            Col::new(self.i18n.t("cql-col-name")),
            Col::new(self.i18n.t("cql-measure-criteria")),
        ]
    }

    /// The <h1>: the artifact's title, else its name.
    fn heading(&self) -> String {
        self.view
            .header
            .title
            .clone()
            .unwrap_or_else(|| self.view.header.name.clone())
    }
}

#[derive(Template)]
#[template(path = "pages/cql-plan.html")]
pub(crate) struct PlanPage {
    status: crate::Status,
    i18n: I18n,
    active_page: &'static str,
    view: PlanView,
    status_class: &'static str,
    editor_href: String,
    degraded: Option<String>,
}

impl PlanPage {
    /// The <h1>: the artifact's title, else its name.
    fn heading(&self) -> String {
        self.view
            .header
            .title
            .clone()
            .unwrap_or_else(|| self.view.header.name.clone())
    }
}

async fn read_artifact(
    state: &WebState,
    resource_type: &str,
    id: &str,
    version: FhirVersion,
    tenant: &str,
) -> Option<Value> {
    if !artifacts::valid_id(id) {
        return None;
    }
    match state
        .conformance
        .read_resource(resource_type, id, version, tenant)
        .await
    {
        Ok(r) => Some(r),
        Err(e) => {
            tracing::info!("CQL console: {resource_type}/{id} not readable: {e}");
            None
        }
    }
}

async fn measure_page(
    State(state): State<WebState>,
    Path(id): Path<String>,
    locale: RequestLocale,
    rv: RequestVersion,
    rt: RequestTenant,
) -> Response {
    let i18n = I18n::new(locale);
    let status = current_status(&state, rv.0, &rt);
    let Some(measure) = read_artifact(&state, "Measure", &id, rv.0, &rt.id).await else {
        let back = i18n.t("cql-back");
        return render_not_found(status, i18n, "cql", "/ui/cql", back);
    };
    let (all, degraded) = load_artifacts(&state, rv.0, &rt.id).await;
    let view = artifacts::measure_view(&measure, &Resolver::new(&all));
    render(MeasurePage {
        status,
        i18n,
        active_page: "cql",
        status_class: crate::status_tag_class(&view.header.status),
        editor_href: editor_href("Measure", &id),
        view,
        degraded,
    })
}

async fn plan_page(
    State(state): State<WebState>,
    Path(id): Path<String>,
    locale: RequestLocale,
    rv: RequestVersion,
    rt: RequestTenant,
) -> Response {
    let i18n = I18n::new(locale);
    let status = current_status(&state, rv.0, &rt);
    let Some(plan) = read_artifact(&state, "PlanDefinition", &id, rv.0, &rt.id).await else {
        let back = i18n.t("cql-back");
        return render_not_found(status, i18n, "cql", "/ui/cql", back);
    };
    let (all, degraded) = load_artifacts(&state, rv.0, &rt.id).await;
    let view = artifacts::plan_view(&plan, &Resolver::new(&all));
    render(PlanPage {
        status,
        i18n,
        active_page: "cql",
        status_class: crate::status_tag_class(&view.header.status),
        editor_href: editor_href("PlanDefinition", &id),
        view,
        degraded,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_filter_values_are_validated() {
        assert_eq!(
            parse_package("hl7.fhir.uv.cpg#2.0.0"),
            Some(("hl7.fhir.uv.cpg".into(), "2.0.0".into()))
        );
        assert_eq!(
            parse_package("a|1.0.0-ballot"),
            Some(("a".into(), "1.0.0-ballot".into()))
        );
        assert_eq!(parse_package("../x#1"), None);
        assert_eq!(parse_package("x"), None);
        assert_eq!(parse_package("x#1/../2"), None);
    }

    #[test]
    fn include_targets_resolve_by_name_and_version() {
        let lib = |id: &str, name: &str, v: &str| {
            artifacts::summarize(
                "Library",
                &serde_json::json!({"id": id, "name": name, "version": v, "url": format!("http://x/Library/{name}")}),
            )
            .unwrap()
        };
        let all = vec![
            lib("a", "FHIRHelpers", "4.0.1"),
            lib("b", "FHIRHelpers", "4.4.000"),
        ];
        assert_eq!(
            include_target(&all, "FHIRHelpers", Some("4.0.1"))
                .unwrap()
                .id,
            "a"
        );
        assert_eq!(include_target(&all, "FHIRHelpers", None).unwrap().id, "b");
        assert!(include_target(&all, "Nope", None).is_none());
    }
}
