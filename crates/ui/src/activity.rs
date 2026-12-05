//! The topbar activity chip (console redesign §5.2): how many terminology
//! imports, sync runs, endpoint provisionings (duplication copies) and
//! validation scans are queued or running right now, with a pulsing dot
//! while anything is. `GET /ui/activity` answers the chip as a fragment;
//! the topbar loads it once and refreshes it every 30 s (every 5 s while an
//! endpoint is provisioning, whose percent the chip shows and links to).

use askama::Template;
use axum::{
    Router,
    http::HeaderMap,
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use helios_endpoints::sync::SyncRunState;

use crate::i18n::{I18n, RequestLocale};
use crate::{WebState, render};

/// The route (merged into the console router).
pub(crate) fn routes() -> Router<WebState> {
    Router::new().route("/ui/activity", get(chip))
}

#[derive(Template)]
#[template(path = "partials/shell/activity-chip.html")]
struct Chip {
    i18n: I18n,
    imports: u32,
    syncs: u32,
    scans: u32,
    /// Endpoints being provisioned (duplication copies still live).
    provisioning: u32,
    /// The first one's name and percent (single-provisioning label).
    prov_endpoint: String,
    prov_percent: u32,
    href: String,
}

impl Chip {
    fn running(&self) -> u32 {
        self.imports + self.syncs + self.scans + self.provisioning
    }
}

async fn chip(locale: RequestLocale, headers: HeaderMap) -> Response {
    let imports = match crate::terminology_console::upstream() {
        Some(up) => helios_hts_ui::active_jobs(up).await.unwrap_or(0) as u32,
        None => 0,
    };
    let (syncs, provs) = match helios_sync::global() {
        Some(s) => {
            // Duplication copies count as provisioning, not as sync runs.
            let syncs = s.list().await.map_or(0, |jobs| {
                jobs.iter()
                    .filter(|j| {
                        !j.job
                            .pointer("/spec/description")
                            .and_then(|d| d.as_str())
                            .is_some_and(|d| {
                                d.starts_with(helios_sync::provision::DUPLICATION_PREFIX)
                            })
                    })
                    .filter(|j| {
                        j.last_run.as_ref().is_some_and(|r| {
                            matches!(r.state, SyncRunState::Running | SyncRunState::Queued)
                        })
                    })
                    .count() as u32
            });
            let provs: Vec<_> = s
                .provisionings()
                .await
                .unwrap_or_default()
                .into_iter()
                .filter(|p| p.state.is_live())
                .collect();
            (syncs, provs)
        }
        None => (0, Vec::new()),
    };
    let scans = crate::validation_scan::live_count().await;
    let href = if let Some(p) = provs.first() {
        format!("/ui/e/{}", p.endpoint)
    } else if imports > 0 || (syncs == 0 && crate::terminology_console::installed()) {
        "/ui/terminology/jobs".to_string()
    } else {
        "/ui/sync".to_string()
    };
    // The chip is a fragment for the topbar's htmx refresh. A plain browser
    // visit (typed URL, bookmark, a no-JS click) goes where the chip links
    // instead of rendering the bare fragment as a page.
    if !headers.contains_key("hx-request") {
        return Redirect::to(&href).into_response();
    }
    render(Chip {
        i18n: I18n::new(locale),
        imports,
        syncs,
        scans,
        provisioning: provs.len() as u32,
        prov_endpoint: provs
            .first()
            .map(|p| p.endpoint.clone())
            .unwrap_or_default(),
        prov_percent: provs
            .first()
            .map_or(0, |p| (p.percent.floor() as u32).min(99)),
        href,
    })
}
