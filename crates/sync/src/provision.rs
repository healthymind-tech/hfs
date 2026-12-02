//! Provisioning progress of endpoint duplication (design §9.3): the live
//! tracker the engine feeds while a duplication run copies, and the status
//! view the admin API (`GET /admin/endpoints/{name}/provisioning`) and the
//! console (endpoint card, endpoint home, activity chip) read.
//!
//! The tracker keeps the current attempt's figures in memory; the engine
//! persists [`ProvisionTracker::snapshot`] inside the run's `progress` JSONB
//! with every checkpoint, and about once a second while the in-database
//! copy runs (one long transaction with no checkpoints of its own). The
//! snapshot is the live attempt merged over what the run had persisted
//! before (the floor), so a takeover never moves the bar backwards (see
//! `helios_endpoints::provision`).
//!
//! Weights are work units ≈ relative copy cost per row, measured on the
//! PostgreSQL in-database copy of a 51k-resource tenant (557k index rows,
//! 45 indexes on `search_index`), per row warm / cold cache: `resources`
//! 113 / 164 µs, history 114 / 105 µs, search index 82 / 188 µs, full
//! text 153 / 400 µs. Commit + cache reload, profile registration and the
//! catch-up pass took under a second each warm and 8–37 s cold; they get
//! a few percent. The overall percent is the weighted sum of each phase's
//! done/total.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::{DateTime, Utc};
use helios_endpoints::model::EndpointStatus;
use helios_endpoints::provision::{
    FULL_BP, PhaseKey, PhaseState, PhaseUnit, ProvisionPhase, ProvisionProgress,
};
use helios_endpoints::sync::{SyncJob, SyncPeer, SyncRun, SyncRunState};
use serde::Serialize;

use crate::copier::{CopyEvent, CopyObserver, CopyPlan, CopyStep};

/// Description prefix of the jobs [`SyncService::duplicate`](crate::SyncService::duplicate) creates.
pub const DUPLICATION_PREFIX: &str = "Endpoint duplication ";

/// Work units per `resources` row (JSONB copy plus primary-key insert).
pub const W_RESOURCE_ROW: u64 = 10;
/// Work units per `resource_history` row.
pub const W_HISTORY_ROW: u64 = 9;
/// Work units per (estimated) `search_index` row.
pub const W_SEARCH_INDEX_ROW: u64 = 9;
/// Work units per `resource_fts` row (one per resource; two GIN indexes).
pub const W_FULL_TEXT_ROW: u64 = 20;
/// Commit + cache reload, percent of the data work.
pub const FINALIZING_PERCENT: u64 = 5;
/// Work units per package registry row.
pub const W_PACKAGE_ROW: u64 = 1;
/// Work units per StructureDefinition handed to the validation registry.
pub const W_PROFILE: u64 = 20;
/// Work units per resource of the paged (write-path) copy: a validated,
/// indexed, audited `PUT`.
pub const W_PAGED_RESOURCE: u64 = 60;

static INSTANCE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Names this process in the progress (set by the runtime).
pub fn set_instance(id: &str) {
    let _ = INSTANCE.set(id.to_string());
}

/// This process's instance id, when the runtime set it.
pub fn instance() -> Option<String> {
    INSTANCE.get().cloned()
}

/// Whether `job` is the copy job of an endpoint duplication.
pub fn is_duplication(job: &SyncJob) -> bool {
    job.spec
        .description
        .as_deref()
        .is_some_and(|d| d.starts_with(DUPLICATION_PREFIX))
}

/// The endpoint a duplication job fills.
pub fn duplication_target(job: &SyncJob) -> Option<&str> {
    match &job.spec.target {
        SyncPeer::Endpoint { name } if is_duplication(job) => Some(name),
        _ => None,
    }
}

fn phase_of(step: CopyStep) -> PhaseKey {
    match step {
        CopyStep::Resources => PhaseKey::Resources,
        CopyStep::History => PhaseKey::History,
        CopyStep::SearchIndex => PhaseKey::SearchIndex,
        CopyStep::FullText => PhaseKey::FullText,
        CopyStep::Packages => PhaseKey::Packages,
    }
}

/// The live progress of one duplication run on this worker.
pub struct ProvisionTracker {
    live: Mutex<ProvisionProgress>,
    floor: Option<ProvisionProgress>,
    stop: Arc<AtomicBool>,
}

impl ProvisionTracker {
    /// Starts tracking `run` of `job`: continues the run's persisted
    /// progress as a new attempt (takeover), or begins one.
    pub fn begin(
        job: &SyncJob,
        run: &SyncRun,
        method: &str,
        instance: Option<String>,
        stop: Arc<AtomicBool>,
        now: DateTime<Utc>,
    ) -> Self {
        let floor = run.progress.provision.clone();
        let mut live = match &floor {
            Some(f) => {
                let mut l = f.next_attempt(now);
                l.method = method.to_string();
                l
            }
            None => ProvisionProgress::new(method, job.created_at, now),
        };
        live.instance = instance;
        let settings = live.phase_mut(PhaseKey::Settings);
        settings.unit = PhaseUnit::Steps;
        settings.total = Some(1);
        settings.started_at = Some(job.created_at);
        settings.finish(run.created_at.max(job.created_at));
        live.phase_mut(PhaseKey::Preparing).start(now);
        // Until the plan is known: a nominal split so the first figures
        // are not 0 % of nothing.
        for (k, w) in [
            (PhaseKey::Preparing, 1),
            (PhaseKey::Settings, 1),
            (PhaseKey::Resources, 90),
            (PhaseKey::Enabling, 1),
        ] {
            let p = live.phase_mut(k);
            if p.weight == 0 {
                p.weight = w;
            }
        }
        Self {
            live: Mutex::new(live),
            floor,
            stop,
        }
    }

    /// Runs `f` on the live progress.
    pub fn with<R>(&self, f: impl FnOnce(&mut ProvisionProgress) -> R) -> R {
        let mut g = self.live.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut g)
    }

    /// What to persist now: the live attempt (refreshed) over the floor.
    pub fn snapshot(&self, now: DateTime<Utc>) -> ProvisionProgress {
        let live = self.with(|p| {
            p.refresh(now);
            p.clone()
        });
        match &self.floor {
            Some(f) => live.merged_over(f),
            None => live,
        }
    }

    /// Weights and totals of an in-database copy from its plan.
    pub fn plan_copy(&self, plan: &CopyPlan, include_history: bool, now: DateTime<Utc>) {
        let resources: u64 = plan.resources_by_type.iter().map(|(_, n)| n).sum();
        let profiles = plan
            .resources_by_type
            .iter()
            .find(|(t, _)| t == "StructureDefinition")
            .map_or(0, |(_, n)| *n);
        self.with(|p| {
            let data = resources * W_RESOURCE_ROW
                + plan.history_rows * W_HISTORY_ROW
                + plan.search_index_rows * W_SEARCH_INDEX_ROW
                + resources * W_FULL_TEXT_ROW
                + plan.package_rows * W_PACKAGE_ROW
                + profiles * W_PROFILE;
            let small = (data / 100).max(10);
            let typed = |ph: &mut ProvisionPhase, weight: u64| {
                ph.unit = PhaseUnit::Resources;
                ph.total = Some(resources);
                ph.exact = true;
                ph.weight = weight.max(1);
                for (t, n) in &plan.resources_by_type {
                    ph.type_mut(t).total = Some(*n);
                }
            };
            let pr = p.phase_mut(PhaseKey::Preparing);
            pr.unit = PhaseUnit::Steps;
            pr.total = Some(1);
            pr.weight = small;
            pr.finish(now);
            p.phase_mut(PhaseKey::Settings).weight = (small / 2).max(5);
            typed(p.phase_mut(PhaseKey::Resources), resources * W_RESOURCE_ROW);
            let h = p.phase_mut(PhaseKey::History);
            if plan.steps.contains(&CopyStep::History) {
                typed(h, plan.history_rows * W_HISTORY_ROW);
                if !include_history {
                    // Current versions only: one history row per resource.
                    h.weight = (resources * W_HISTORY_ROW).max(1);
                }
            } else {
                h.skip();
            }
            let si = p.phase_mut(PhaseKey::SearchIndex);
            if plan.steps.contains(&CopyStep::SearchIndex) {
                // Unit: resources (exact); weight: estimated index rows.
                typed(si, plan.search_index_rows * W_SEARCH_INDEX_ROW);
            } else {
                si.skip();
            }
            let ft = p.phase_mut(PhaseKey::FullText);
            if plan.steps.contains(&CopyStep::FullText) {
                typed(ft, resources * W_FULL_TEXT_ROW);
            } else {
                ft.skip();
            }
            let fin = p.phase_mut(PhaseKey::Finalizing);
            fin.unit = PhaseUnit::Steps;
            fin.total = Some(1);
            fin.weight = (data * FINALIZING_PERCENT / 100).max(5);
            let pk = p.phase_mut(PhaseKey::Packages);
            if plan.steps.contains(&CopyStep::Packages) {
                pk.unit = PhaseUnit::Rows;
                pk.total = Some(plan.package_rows);
                pk.exact = true;
                pk.weight = (plan.package_rows * W_PACKAGE_ROW).max(1);
            } else {
                pk.skip();
            }
            let v = p.phase_mut(PhaseKey::Validation);
            v.unit = PhaseUnit::Resources;
            v.total = Some(profiles);
            v.exact = true;
            // Reading the copied profiles back costs a pass even when there
            // are few (≈ 0–4 % of the data work, warm / cold).
            v.weight = profiles * W_PROFILE + data / 50 + 1;
            let c = p.phase_mut(PhaseKey::CatchUp);
            c.unit = PhaseUnit::Resources;
            // One incremental pass over the source's history since the
            // copy started (≈ 0–3.5 %, warm / cold).
            c.weight = (data / 50).max(10);
            let e = p.phase_mut(PhaseKey::Enabling);
            e.unit = PhaseUnit::Steps;
            e.total = Some(1);
            e.weight = (small / 2).max(5);
        });
    }

    /// Weights and totals of a paged (write-path) copy: `estimate` is the
    /// source's resource count (an estimate: deleted resources and type
    /// filters are not reflected), `None` when it cannot be counted.
    pub fn plan_paged(&self, estimate: Option<u64>, now: DateTime<Utc>) {
        self.with(|p| {
            let n = estimate.unwrap_or(0);
            let data = n * W_PAGED_RESOURCE;
            let small = (data / 100).max(10);
            let pr = p.phase_mut(PhaseKey::Preparing);
            pr.unit = PhaseUnit::Steps;
            pr.total = Some(1);
            pr.weight = small;
            pr.finish(now);
            p.phase_mut(PhaseKey::Settings).weight = (small / 2).max(5);
            let r = p.phase_mut(PhaseKey::Resources);
            r.unit = PhaseUnit::Resources;
            r.total = estimate;
            r.exact = false;
            r.weight = data.max(100);
            r.start(now);
            for k in [
                PhaseKey::History,
                PhaseKey::SearchIndex,
                PhaseKey::FullText,
                PhaseKey::Packages,
                PhaseKey::Finalizing,
                PhaseKey::Validation,
            ] {
                p.phase_mut(k).skip();
            }
            let c = p.phase_mut(PhaseKey::CatchUp);
            c.unit = PhaseUnit::Resources;
            c.weight = small;
            let e = p.phase_mut(PhaseKey::Enabling);
            e.unit = PhaseUnit::Steps;
            e.total = Some(1);
            e.weight = (small / 2).max(5);
        });
    }

    /// The paged copy applied `n` more resources of the given types.
    pub fn paged_applied(&self, by_type: &HashMap<String, u64>) {
        self.with(|p| {
            let r = p.phase_mut(PhaseKey::Resources);
            let mut last = None;
            for (t, n) in by_type {
                r.done += n;
                r.type_mut(t).done += n;
                last = Some(t.clone());
            }
            if let Some(t) = last {
                r.current_type = Some(t);
            }
            // An estimate that turned out low grows with the work.
            if let Some(total) = r.total
                && r.done > total
            {
                r.total = Some(r.done);
            }
        });
    }

    /// Marks `key` running.
    pub fn start(&self, key: PhaseKey, now: DateTime<Utc>) {
        self.with(|p| p.phase_mut(key).start(now));
    }

    /// Marks `key` done.
    pub fn finish(&self, key: PhaseKey, now: DateTime<Utc>) {
        self.with(|p| p.phase_mut(key).finish(now));
    }

    /// Records the error and fails the running phase.
    pub fn fail(&self, error: &str, now: DateTime<Utc>) {
        self.with(|p| {
            p.error = Some(error.to_string());
            p.updated_at = now;
            for ph in &mut p.phases {
                if ph.state == PhaseState::Running {
                    ph.state = PhaseState::Failed;
                }
            }
        });
    }

    /// The data phases ended.
    pub fn data_finished(&self, now: DateTime<Utc>) {
        self.with(|p| {
            p.finished_at.get_or_insert(now);
        });
    }
}

impl CopyObserver for ProvisionTracker {
    fn event(&self, e: CopyEvent<'_>) -> bool {
        let now = Utc::now();
        self.with(|p| match e {
            // Totals are set by the engine (`plan_copy`).
            CopyEvent::Planned(_) => {}
            CopyEvent::StepStarted(s) => p.phase_mut(phase_of(s)).start(now),
            CopyEvent::Chunk {
                step,
                resource_type,
                done,
                rows,
            } => {
                let ph = p.phase_mut(phase_of(step));
                ph.start(now);
                ph.current_type = Some(resource_type.to_string());
                let t = ph.type_mut(resource_type);
                let before = t.done;
                t.done = t.done.max(done);
                let grown = t.done - before;
                ph.done += grown;
                let _ = rows;
            }
            CopyEvent::StepFinished { step, rows } => {
                let ph = p.phase_mut(phase_of(step));
                if ph.unit == PhaseUnit::Rows {
                    ph.done = ph.done.max(rows);
                }
                ph.finish(now);
            }
            CopyEvent::Finalizing => p.phase_mut(PhaseKey::Finalizing).start(now),
        });
        !self.stop.load(Ordering::Relaxed)
    }
}

// ---------------------------------------------------------------------------
// Status view (API + console)
// ---------------------------------------------------------------------------

/// Where provisioning is, for the API and the console.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ProvisioningState {
    /// Waiting for a worker.
    Queued,
    /// Copying.
    Running,
    /// Copied; the endpoint is being enabled.
    Enabling,
    /// Done: the endpoint is enabled (or was disabled since).
    Complete,
    /// The copy failed (Retry resumes).
    Failed,
    /// Cancelled by an operator (Retry starts again).
    Cancelled,
}

impl ProvisioningState {
    /// Still moving (the console keeps polling).
    pub fn is_live(self) -> bool {
        matches!(self, Self::Queued | Self::Running | Self::Enabling)
    }

    /// Wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Enabling => "enabling",
            Self::Complete => "complete",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

/// `GET /admin/endpoints/{name}/provisioning`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProvisioningStatus {
    /// The endpoint.
    pub endpoint: String,
    /// Its lifecycle status (`provisioning` until enabled).
    pub endpoint_status: Option<EndpointStatus>,
    /// Where provisioning is.
    pub state: ProvisioningState,
    /// The copy job.
    pub job_id: String,
    /// The latest run of it.
    pub run_id: String,
    /// The run's state.
    pub run_state: SyncRunState,
    /// `storage-copy` or `paged-read`.
    pub method: Option<String>,
    /// Overall percent (0–100, one decimal), weighted by work; never
    /// decreases within a run.
    pub percent: f64,
    /// Provisioning started (the duplicate request).
    pub started_at: DateTime<Utc>,
    /// Last progress update.
    pub updated_at: Option<DateTime<Utc>>,
    /// Ended.
    pub finished_at: Option<DateTime<Utc>>,
    /// Seconds left at the recent rate (`null`: not enough history yet).
    pub eta_seconds: Option<u64>,
    /// Worker attempt (1 + takeovers).
    pub attempt: u32,
    /// A takeover is redoing work (the percent holds until it passes the
    /// previous point).
    pub resuming: bool,
    /// The phase being worked.
    pub current_phase: Option<PhaseKey>,
    /// The resource type being worked.
    pub current_type: Option<String>,
    /// Every phase.
    pub phases: Vec<ProvisionPhase>,
    /// Why it failed / was cancelled.
    pub error: Option<String>,
    /// What can be done (`cancel`, `retry`) and where.
    pub actions: ProvisioningActions,
}

/// Links of the actions the status allows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ProvisioningActions {
    /// `POST` here cancels the copy (it rolls back; the endpoint stays
    /// `provisioning`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cancel: Option<String>,
    /// `POST` here starts the copy again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry: Option<String>,
}

/// Builds the status of `endpoint` from its duplication job's latest run.
pub fn status(
    endpoint: &str,
    endpoint_status: Option<EndpointStatus>,
    job: &SyncJob,
    run: &SyncRun,
    now: DateTime<Utc>,
) -> ProvisioningStatus {
    let enabled = matches!(
        endpoint_status,
        Some(EndpointStatus::Enabled | EndpointStatus::Disabled)
    );
    let state = match run.state {
        SyncRunState::Queued => ProvisioningState::Queued,
        SyncRunState::Running => ProvisioningState::Running,
        SyncRunState::Succeeded if enabled => ProvisioningState::Complete,
        SyncRunState::Succeeded => ProvisioningState::Enabling,
        SyncRunState::Failed if enabled => ProvisioningState::Complete,
        SyncRunState::Failed => ProvisioningState::Failed,
        SyncRunState::Cancelled if enabled => ProvisioningState::Complete,
        SyncRunState::Cancelled => ProvisioningState::Cancelled,
    };
    let mut prog = run.progress.provision.clone();
    if let Some(p) = prog.as_mut() {
        if state == ProvisioningState::Complete {
            for ph in &mut p.phases {
                if !ph.state.is_complete() && ph.weight > 0 {
                    ph.finish(run.finished_at.unwrap_or(now));
                }
            }
            p.percent_bp = FULL_BP;
            p.live_bp = FULL_BP;
        } else if state == ProvisioningState::Enabling {
            p.phase_mut(PhaseKey::Enabling)
                .start(run.finished_at.unwrap_or(now));
        }
    }
    let error = run
        .error
        .clone()
        .or_else(|| prog.as_ref().and_then(|p| p.error.clone()))
        .filter(|_| {
            matches!(
                state,
                ProvisioningState::Failed | ProvisioningState::Cancelled
            )
        });
    let current = prog
        .as_ref()
        .filter(|_| state.is_live())
        .and_then(|p| p.current_phase().cloned());
    let actions = ProvisioningActions {
        cancel: matches!(
            state,
            ProvisioningState::Queued | ProvisioningState::Running
        )
        .then(|| format!("/admin/sync/jobs/{}/$cancel", job.id)),
        retry: matches!(
            state,
            ProvisioningState::Failed | ProvisioningState::Cancelled
        )
        .then(|| format!("/admin/sync/jobs/{}/$retry", job.id)),
    };
    ProvisioningStatus {
        endpoint: endpoint.to_string(),
        endpoint_status,
        state,
        job_id: job.id.clone(),
        run_id: run.id.clone(),
        run_state: run.state,
        method: prog.as_ref().map(|p| p.method.clone()),
        percent: prog
            .as_ref()
            .map_or(0.0, |p| (p.percent() * 10.0).round() / 10.0),
        started_at: prog.as_ref().map_or(job.created_at, |p| p.started_at),
        updated_at: prog.as_ref().map(|p| p.updated_at),
        finished_at: run.finished_at,
        eta_seconds: prog
            .as_ref()
            .filter(|_| state == ProvisioningState::Running)
            .and_then(|p| p.eta_secs()),
        attempt: prog.as_ref().map_or(1, |p| p.attempt),
        resuming: prog.as_ref().is_some_and(|p| p.redoing()) && state.is_live(),
        current_phase: current.as_ref().map(|p| p.key),
        current_type: current.as_ref().and_then(|p| p.current_type.clone()),
        phases: prog.map(|p| p.phases).unwrap_or_default(),
        error,
        actions,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use helios_endpoints::sync::{RunReason, SyncCursor, SyncJobSpec, SyncProgress};
    use serde_json::json;

    fn t(s: i64) -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(1_800_000_000 + s, 0).unwrap()
    }

    fn job() -> SyncJob {
        let spec: SyncJobSpec = serde_json::from_value(json!({
            "name": "duplicate a → b (1)",
            "description": "Endpoint duplication a → b.",
            "source": {"kind": "endpoint", "name": "a"},
            "target": {"kind": "endpoint", "name": "b"},
            "initialLoad": "storage-copy",
            "trigger": {"type": "manual"},
            "enabled": true
        }))
        .unwrap();
        SyncJob {
            id: "j1".into(),
            spec,
            revision: 1,
            next_run_at: None,
            created_at: t(0),
            updated_at: t(0),
            created_by: None,
        }
    }

    fn run(state: SyncRunState, provision: Option<ProvisionProgress>) -> SyncRun {
        SyncRun {
            id: "r1".into(),
            job_id: "j1".into(),
            state,
            reason: RunReason::Duplicate,
            cursor: SyncCursor::default(),
            progress: SyncProgress {
                provision,
                ..Default::default()
            },
            error: None,
            cluster_job_id: None,
            created_at: t(1),
            started_at: Some(t(2)),
            finished_at: None,
        }
    }

    fn plan() -> CopyPlan {
        CopyPlan {
            resources_by_type: vec![("Observation".into(), 900), ("Patient".into(), 100)],
            history_rows: 1000,
            search_index_rows: 30_000,
            package_rows: 0,
            steps: vec![
                CopyStep::Resources,
                CopyStep::History,
                CopyStep::SearchIndex,
                CopyStep::FullText,
            ],
        }
    }

    fn tracker(run: &SyncRun) -> ProvisionTracker {
        ProvisionTracker::begin(
            &job(),
            run,
            "storage-copy",
            Some("i1".into()),
            Arc::new(AtomicBool::new(false)),
            t(3),
        )
    }

    #[test]
    fn duplication_jobs_are_recognized() {
        let j = job();
        assert!(is_duplication(&j));
        assert_eq!(duplication_target(&j), Some("b"));
        let mut other = job();
        other.spec.description = Some("nightly".into());
        assert!(!is_duplication(&other));
        assert_eq!(duplication_target(&other), None);
    }

    #[test]
    fn copy_events_move_the_phases_and_the_percent() {
        let r = run(SyncRunState::Running, None);
        let tr = tracker(&r);
        tr.plan_copy(&plan(), false, t(4));
        let s0 = tr.snapshot(t(4));
        assert_eq!(
            s0.phase(PhaseKey::Settings).unwrap().state,
            PhaseState::Done
        );
        assert_eq!(
            s0.phase(PhaseKey::Preparing).unwrap().state,
            PhaseState::Done
        );
        assert_eq!(
            s0.phase(PhaseKey::Packages).unwrap().state,
            PhaseState::Skipped
        );
        let p0 = s0.percent_bp;
        assert!(p0 > 0 && p0 < 300, "{p0}");

        assert!(tr.event(CopyEvent::StepStarted(CopyStep::Resources)));
        assert!(tr.event(CopyEvent::Chunk {
            step: CopyStep::Resources,
            resource_type: "Observation",
            done: 450,
            rows: 450
        }));
        let s1 = tr.snapshot(t(6));
        let res = s1.phase(PhaseKey::Resources).unwrap();
        assert_eq!(res.done, 450);
        assert_eq!(res.current_type.as_deref(), Some("Observation"));
        assert_eq!(res.current().unwrap().total, Some(900));
        assert!(s1.percent_bp > p0);
        // Repeated / older chunk figures never lower anything.
        tr.event(CopyEvent::Chunk {
            step: CopyStep::Resources,
            resource_type: "Observation",
            done: 300,
            rows: 0,
        });
        let s2 = tr.snapshot(t(8));
        assert_eq!(s2.phase(PhaseKey::Resources).unwrap().done, 450);
        assert!(s2.percent_bp >= s1.percent_bp);
        tr.event(CopyEvent::StepFinished {
            step: CopyStep::Resources,
            rows: 1000,
        });
        let s3 = tr.snapshot(t(9));
        let res = s3.phase(PhaseKey::Resources).unwrap();
        assert_eq!((res.state, res.done), (PhaseState::Done, 1000));
        assert!(s3.percent_bp > s2.percent_bp);
        // Resources: 10 of 10 + 9 + 30 × 9 + 20 = 309 units per resource
        // (≈ 3.2 % of the data work), plus preparing and settings.
        assert!((250..700).contains(&s3.percent_bp), "{}", s3.percent_bp);
    }

    #[test]
    fn stop_flag_stops_the_copy() {
        let r = run(SyncRunState::Running, None);
        let stop = Arc::new(AtomicBool::new(false));
        let tr = ProvisionTracker::begin(&job(), &r, "storage-copy", None, stop.clone(), t(3));
        assert!(tr.event(CopyEvent::StepStarted(CopyStep::Resources)));
        stop.store(true, Ordering::Relaxed);
        assert!(!tr.event(CopyEvent::StepStarted(CopyStep::History)));
    }

    #[test]
    fn takeover_continues_from_the_persisted_progress() {
        // Attempt 1 got half way through resources and persisted that.
        let r = run(SyncRunState::Running, None);
        let first = tracker(&r);
        first.plan_copy(&plan(), false, t(4));
        first.event(CopyEvent::Chunk {
            step: CopyStep::Resources,
            resource_type: "Observation",
            done: 900,
            rows: 900,
        });
        let persisted = first.snapshot(t(10));
        // Attempt 2 (another instance) starts the copy over.
        let r2 = run(SyncRunState::Running, Some(persisted.clone()));
        let second = ProvisionTracker::begin(
            &job(),
            &r2,
            "storage-copy",
            Some("i2".into()),
            Arc::new(AtomicBool::new(false)),
            t(80),
        );
        let s = second.snapshot(t(80));
        assert_eq!(s.attempt, 2);
        assert!(s.percent_bp >= persisted.percent_bp, "never backwards");
        assert_eq!(s.phase(PhaseKey::Resources).unwrap().done, 900);
        assert!(s.redoing());
        second.plan_copy(&plan(), false, t(81));
        second.event(CopyEvent::Chunk {
            step: CopyStep::Resources,
            resource_type: "Observation",
            done: 100,
            rows: 100,
        });
        let s2 = second.snapshot(t(82));
        assert!(s2.percent_bp >= s.percent_bp);
        assert_eq!(s2.phase(PhaseKey::Resources).unwrap().done, 900);
        assert_eq!(s2.instance.as_deref(), Some("i2"));
        // Status view of the persisted takeover.
        let st = status(
            "b",
            Some(EndpointStatus::Provisioning),
            &job(),
            &run(SyncRunState::Running, Some(s2)),
            t(82),
        );
        assert!(st.resuming);
        assert_eq!(st.attempt, 2);
        assert_eq!(st.state, ProvisioningState::Running);
        assert_eq!(st.current_phase, Some(PhaseKey::Resources));
    }

    #[test]
    fn paged_copy_grows_a_low_estimate() {
        let r = run(SyncRunState::Running, None);
        let tr = ProvisionTracker::begin(
            &job(),
            &r,
            "paged-read",
            None,
            Arc::new(AtomicBool::new(false)),
            t(3),
        );
        tr.plan_paged(Some(10), t(4));
        let mut m = HashMap::new();
        m.insert("Patient".to_string(), 12);
        tr.paged_applied(&m);
        let s = tr.snapshot(t(5));
        let r = s.phase(PhaseKey::Resources).unwrap();
        assert_eq!((r.done, r.total, r.exact), (12, Some(12), false));
        assert!(s.percent_bp < FULL_BP);
        assert_eq!(
            s.phase(PhaseKey::History).unwrap().state,
            PhaseState::Skipped
        );
    }

    #[test]
    fn status_states_and_actions() {
        let r = run(SyncRunState::Running, None);
        let tr = tracker(&r);
        tr.plan_copy(&plan(), false, t(4));
        let p = tr.snapshot(t(5));
        let prov = Some(EndpointStatus::Provisioning);

        let q = status("b", prov, &job(), &run(SyncRunState::Queued, None), t(5));
        assert_eq!(q.state, ProvisioningState::Queued);
        assert_eq!(q.percent, 0.0);
        assert!(q.actions.cancel.is_some() && q.actions.retry.is_none());

        let running = status(
            "b",
            prov,
            &job(),
            &run(SyncRunState::Running, Some(p.clone())),
            t(5),
        );
        assert_eq!(running.state, ProvisioningState::Running);
        assert_eq!(
            running.actions.cancel.as_deref(),
            Some("/admin/sync/jobs/j1/$cancel")
        );
        assert_eq!(running.method.as_deref(), Some("storage-copy"));

        let enabling = status(
            "b",
            prov,
            &job(),
            &run(SyncRunState::Succeeded, Some(p.clone())),
            t(5),
        );
        assert_eq!(enabling.state, ProvisioningState::Enabling);
        assert!(enabling.state.is_live());
        assert!(enabling.actions.cancel.is_none());

        let done = status(
            "b",
            Some(EndpointStatus::Enabled),
            &job(),
            &run(SyncRunState::Succeeded, Some(p.clone())),
            t(5),
        );
        assert_eq!(done.state, ProvisioningState::Complete);
        assert_eq!(done.percent, 100.0);
        assert!(done.phases.iter().all(|ph| ph.state.is_complete()));
        assert!(done.eta_seconds.is_none() && done.current_phase.is_none());

        let mut f = run(SyncRunState::Failed, Some(p.clone()));
        f.error = Some("storage copy failed: boom".into());
        let failed = status("b", prov, &job(), &f, t(5));
        assert_eq!(failed.state, ProvisioningState::Failed);
        assert_eq!(failed.error.as_deref(), Some("storage copy failed: boom"));
        assert_eq!(
            failed.actions.retry.as_deref(),
            Some("/admin/sync/jobs/j1/$retry")
        );
        assert!(failed.actions.cancel.is_none());

        let c = status(
            "b",
            prov,
            &job(),
            &run(SyncRunState::Cancelled, Some(p)),
            t(5),
        );
        assert_eq!(c.state, ProvisioningState::Cancelled);
        assert!(c.actions.retry.is_some());

        let v = serde_json::to_value(&running).unwrap();
        assert_eq!(v["state"], "running");
        assert_eq!(v["endpointStatus"], "provisioning");
        assert!(v["phases"].as_array().unwrap().len() >= 9);
        assert!(v.get("etaSeconds").is_some());
    }
}
