//! The scan store contract ([`ScanStore`]), its in-memory implementation
//! ([`MemoryScanStore`], single instance: SQLite / memory deployments and
//! tests) and a conformance suite every implementation runs
//! ([`conformance`]).
//!
//! Fencing: a worker takes a scan with [`ScanStore::begin`] under the
//! `cluster_jobs` lease it holds (`cluster_job_id`, `token`); every later
//! write of that worker ([`ScanStore::checkpoint`], [`ScanStore::finish`])
//! must still match both, and the scan must still be `running`. A worker
//! whose lease another instance reclaimed — or whose scan an operator
//! cancelled — gets [`ScanStoreError::LeaseLost`] and stops writing.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use chrono::Utc;

use crate::model::{
    FailingResource, FailureFilter, FailurePage, ScanCounters, ScanCursor, ScanRecord, ScanRequest,
    ScanState,
};

/// Store errors.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ScanStoreError {
    /// No such scan.
    #[error("scan not found")]
    NotFound,
    /// The endpoint already has an active (queued, running or paused) scan.
    #[error("endpoint already has an active scan {0}")]
    Active(String),
    /// The scan is not in a state the change applies to.
    #[error("scan is {0}")]
    WrongState(ScanState),
    /// The worker's lease is gone (reclaimed, cancelled, finished).
    #[error("scan lease lost")]
    LeaseLost,
    /// The database failed.
    #[error("scan store unavailable: {0}")]
    Unavailable(String),
}

/// What a checkpoint tells the worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointAck {
    /// A pending operator request.
    pub requested: Option<ScanRequest>,
}

/// Durable scan state.
#[async_trait]
pub trait ScanStore: Send + Sync {
    /// Records a new `queued` scan; [`ScanStoreError::Active`] when its
    /// endpoint already has an active one.
    async fn insert(&self, scan: &ScanRecord) -> Result<(), ScanStoreError>;

    /// One scan.
    async fn get(&self, id: &str) -> Result<Option<ScanRecord>, ScanStoreError>;

    /// An endpoint's scans, newest first.
    async fn list(
        &self,
        endpoint_id: &str,
        limit: usize,
    ) -> Result<Vec<ScanRecord>, ScanStoreError>;

    /// Scans that are queued or running, any endpoint.
    async fn live(&self) -> Result<Vec<ScanRecord>, ScanStoreError>;

    /// Points a `queued` scan at the cluster job carrying it (and resets
    /// the fencing token for that job's leases).
    async fn attach_job(&self, id: &str, cluster_job_id: &str) -> Result<(), ScanStoreError>;

    /// Moves a scan whose state is one of `from` to `to` (operator
    /// actions); clears `requested`; stamps `finished_at` on a terminal
    /// `to`. Returns the updated scan, or [`ScanStoreError::WrongState`].
    async fn transition(
        &self,
        id: &str,
        from: &[ScanState],
        to: ScanState,
    ) -> Result<ScanRecord, ScanStoreError>;

    /// Asks the worker of a `running` scan to pause or cancel.
    async fn request(&self, id: &str, request: ScanRequest) -> Result<ScanRecord, ScanStoreError>;

    /// A worker takes the scan under its lease: `queued`/`running` scan of
    /// this cluster job with an older token → `running` with `token`.
    async fn begin(
        &self,
        id: &str,
        cluster_job_id: &str,
        token: i64,
    ) -> Result<ScanRecord, ScanStoreError>;

    /// Records one page atomically: the cursor, the counters and the page's
    /// failing resources (at most `max_failures` rows in all; the counters
    /// say how many were left out). Fenced.
    #[allow(clippy::too_many_arguments)]
    async fn checkpoint(
        &self,
        id: &str,
        cluster_job_id: &str,
        token: i64,
        cursor: &ScanCursor,
        counters: &ScanCounters,
        failures: &[FailingResource],
        max_failures: u32,
    ) -> Result<CheckpointAck, ScanStoreError>;

    /// The worker ends the scan (`completed`, `paused`, `cancelled`,
    /// `failed`). Fenced.
    async fn finish(
        &self,
        id: &str,
        cluster_job_id: &str,
        token: i64,
        state: ScanState,
        error: Option<&str>,
    ) -> Result<(), ScanStoreError>;

    /// A page of failing resources, ordered by type then id.
    async fn failures(
        &self,
        id: &str,
        filter: &FailureFilter,
        offset: u64,
        limit: u64,
    ) -> Result<FailurePage, ScanStoreError>;

    /// Deletes the endpoint's terminal scans beyond the newest `keep`.
    async fn prune(&self, endpoint_id: &str, keep: usize) -> Result<u64, ScanStoreError>;
}

/// In-memory store: one process, nothing survives a restart. Used where
/// the manager itself is in memory (SQLite and memory backends: endpoints
/// come from `HFS_ENDPOINTS_FILE` and sync runs are in memory too).
#[derive(Debug, Default)]
pub struct MemoryScanStore {
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    scans: BTreeMap<String, ScanRecord>,
    failures: BTreeMap<String, BTreeMap<(String, String), FailingResource>>,
}

impl MemoryScanStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }
}

fn fenced<'a>(
    inner: &'a mut Inner,
    id: &str,
    cluster_job_id: &str,
    token: i64,
) -> Result<&'a mut ScanRecord, ScanStoreError> {
    match inner.scans.get_mut(id) {
        Some(s)
            if s.state == ScanState::Running
                && s.cluster_job_id.as_deref() == Some(cluster_job_id)
                && s.fencing_token == token =>
        {
            Ok(s)
        }
        _ => Err(ScanStoreError::LeaseLost),
    }
}

#[async_trait]
impl ScanStore for MemoryScanStore {
    async fn insert(&self, scan: &ScanRecord) -> Result<(), ScanStoreError> {
        let mut g = self.lock();
        if let Some(active) = g
            .scans
            .values()
            .find(|s| s.endpoint_id == scan.endpoint_id && s.state.is_active())
        {
            return Err(ScanStoreError::Active(active.id.clone()));
        }
        g.scans.insert(scan.id.clone(), scan.clone());
        Ok(())
    }

    async fn get(&self, id: &str) -> Result<Option<ScanRecord>, ScanStoreError> {
        Ok(self.lock().scans.get(id).cloned())
    }

    async fn list(
        &self,
        endpoint_id: &str,
        limit: usize,
    ) -> Result<Vec<ScanRecord>, ScanStoreError> {
        let g = self.lock();
        let mut v: Vec<ScanRecord> = g
            .scans
            .values()
            .filter(|s| s.endpoint_id == endpoint_id)
            .cloned()
            .collect();
        v.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(b.id.cmp(&a.id)));
        v.truncate(limit);
        Ok(v)
    }

    async fn live(&self) -> Result<Vec<ScanRecord>, ScanStoreError> {
        Ok(self
            .lock()
            .scans
            .values()
            .filter(|s| s.state.is_live())
            .cloned()
            .collect())
    }

    async fn attach_job(&self, id: &str, cluster_job_id: &str) -> Result<(), ScanStoreError> {
        let mut g = self.lock();
        let s = g.scans.get_mut(id).ok_or(ScanStoreError::NotFound)?;
        if s.state != ScanState::Queued {
            return Err(ScanStoreError::WrongState(s.state));
        }
        s.cluster_job_id = Some(cluster_job_id.to_string());
        s.fencing_token = 0;
        s.updated_at = Utc::now();
        Ok(())
    }

    async fn transition(
        &self,
        id: &str,
        from: &[ScanState],
        to: ScanState,
    ) -> Result<ScanRecord, ScanStoreError> {
        let mut g = self.lock();
        let s = g.scans.get_mut(id).ok_or(ScanStoreError::NotFound)?;
        if !from.contains(&s.state) {
            return Err(ScanStoreError::WrongState(s.state));
        }
        s.state = to;
        s.requested = None;
        s.updated_at = Utc::now();
        if to.is_terminal() {
            s.finished_at = Some(s.updated_at);
        }
        Ok(s.clone())
    }

    async fn request(&self, id: &str, request: ScanRequest) -> Result<ScanRecord, ScanStoreError> {
        let mut g = self.lock();
        let s = g.scans.get_mut(id).ok_or(ScanStoreError::NotFound)?;
        if s.state != ScanState::Running {
            return Err(ScanStoreError::WrongState(s.state));
        }
        // A cancel overrides a pending pause, never the other way round.
        if s.requested != Some(ScanRequest::Cancel) {
            s.requested = Some(request);
        }
        s.updated_at = Utc::now();
        Ok(s.clone())
    }

    async fn begin(
        &self,
        id: &str,
        cluster_job_id: &str,
        token: i64,
    ) -> Result<ScanRecord, ScanStoreError> {
        let mut g = self.lock();
        let s = g.scans.get_mut(id).ok_or(ScanStoreError::NotFound)?;
        if !s.state.is_live()
            || s.cluster_job_id.as_deref() != Some(cluster_job_id)
            || s.fencing_token >= token
        {
            return Err(ScanStoreError::LeaseLost);
        }
        s.state = ScanState::Running;
        s.fencing_token = token;
        let now = Utc::now();
        s.started_at.get_or_insert(now);
        s.updated_at = now;
        Ok(s.clone())
    }

    #[allow(clippy::too_many_arguments)]
    async fn checkpoint(
        &self,
        id: &str,
        cluster_job_id: &str,
        token: i64,
        cursor: &ScanCursor,
        counters: &ScanCounters,
        failures: &[FailingResource],
        max_failures: u32,
    ) -> Result<CheckpointAck, ScanStoreError> {
        let mut g = self.lock();
        // The store owns the two list counters: the worker's copy of them
        // is ignored.
        let previously_dropped = fenced(&mut g, id, cluster_job_id, token)?
            .counters
            .failures_dropped;
        let rows = g.failures.entry(id.to_string()).or_default();
        let mut counters = counters.clone();
        counters.failures_dropped = previously_dropped;
        for f in failures {
            let key = (f.resource_type.clone(), f.resource_id.clone());
            if rows.contains_key(&key) || (rows.len() as u64) < u64::from(max_failures) {
                rows.insert(key, f.clone());
            } else {
                counters.failures_dropped += 1;
            }
        }
        counters.failures_recorded = rows.len() as u64;
        let s = fenced(&mut g, id, cluster_job_id, token)?;
        s.cursor = cursor.clone();
        s.counters = counters;
        s.updated_at = Utc::now();
        Ok(CheckpointAck {
            requested: s.requested,
        })
    }

    async fn finish(
        &self,
        id: &str,
        cluster_job_id: &str,
        token: i64,
        state: ScanState,
        error: Option<&str>,
    ) -> Result<(), ScanStoreError> {
        let mut g = self.lock();
        let s = fenced(&mut g, id, cluster_job_id, token)?;
        s.state = state;
        s.requested = None;
        s.error = error.map(str::to_string);
        s.updated_at = Utc::now();
        if state.is_terminal() {
            s.finished_at = Some(s.updated_at);
        }
        Ok(())
    }

    async fn failures(
        &self,
        id: &str,
        filter: &FailureFilter,
        offset: u64,
        limit: u64,
    ) -> Result<FailurePage, ScanStoreError> {
        let g = self.lock();
        let Some(rows) = g.failures.get(id) else {
            return Ok(FailurePage::default());
        };
        let matching: Vec<&FailingResource> = rows.values().filter(|f| filter.matches(f)).collect();
        Ok(FailurePage {
            total: matching.len() as u64,
            items: matching
                .into_iter()
                .skip(offset as usize)
                .take(limit as usize)
                .cloned()
                .collect(),
        })
    }

    async fn prune(&self, endpoint_id: &str, keep: usize) -> Result<u64, ScanStoreError> {
        let mut g = self.lock();
        let mut mine: Vec<(chrono::DateTime<Utc>, String, bool)> = g
            .scans
            .values()
            .filter(|s| s.endpoint_id == endpoint_id)
            .map(|s| (s.created_at, s.id.clone(), s.state.is_terminal()))
            .collect();
        mine.sort_by_key(|m| std::cmp::Reverse(m.0));
        let mut n = 0;
        for (_, id, terminal) in mine.into_iter().skip(keep) {
            if terminal {
                g.scans.remove(&id);
                g.failures.remove(&id);
                n += 1;
            }
        }
        Ok(n)
    }
}

/// The store conformance suite: every [`ScanStore`] implementation runs it
/// (the memory store in its unit tests, PostgreSQL in `tests/pg_scan.rs`).
pub mod conformance {
    use super::*;
    use crate::model::{ScanIssue, ScanLimits, ScanSpec};

    /// A fresh queued scan of `endpoint`.
    pub fn scan(id: &str, endpoint: &str) -> ScanRecord {
        let now = Utc::now();
        ScanRecord {
            id: id.to_string(),
            endpoint_id: endpoint.to_string(),
            endpoint_name: endpoint.to_string(),
            tenant_id: format!("t-{endpoint}"),
            state: ScanState::Queued,
            requested: None,
            spec: ScanSpec::default(),
            limits: ScanLimits {
                concurrency: 2,
                page_size: 100,
                max_per_second: 0,
                issues_per_resource: 5,
                max_failures: 3,
            },
            settings: serde_json::json!({"mode": "enforce"}),
            cursor: ScanCursor::default(),
            counters: ScanCounters::default(),
            error: None,
            cluster_job_id: None,
            fencing_token: 0,
            created_by: Some("tester".into()),
            created_at: now,
            started_at: None,
            updated_at: now,
            finished_at: None,
        }
    }

    fn failing(rt: &str, id: &str, code: &str) -> FailingResource {
        FailingResource::from_issues(
            rt,
            id,
            Some("1".into()),
            &[ScanIssue::new("error", code, format!("{rt}.x"), "bad")],
            5,
        )
    }

    /// Runs every check against `store`. Scan ids are derived from
    /// `prefix`, so one database can host several runs.
    pub async fn run(store: &dyn ScanStore, prefix: &str) {
        let ep = format!("{prefix}-ep");
        let a = format!("{prefix}-a");
        let b = format!("{prefix}-b");

        // One active scan per endpoint.
        store.insert(&scan(&a, &ep)).await.unwrap();
        assert_eq!(
            store.insert(&scan(&b, &ep)).await,
            Err(ScanStoreError::Active(a.clone()))
        );
        assert!(store.get(&a).await.unwrap().is_some());
        assert!(store.get("nope").await.unwrap().is_none());

        // Worker lifecycle with fencing.
        store.attach_job(&a, "cj1").await.unwrap();
        assert_eq!(
            store.begin(&a, "other-job", 1).await,
            Err(ScanStoreError::LeaseLost)
        );
        let s = store.begin(&a, "cj1", 1).await.unwrap();
        assert_eq!(s.state, ScanState::Running);
        assert!(s.started_at.is_some());
        assert!(store.live().await.unwrap().iter().any(|s| s.id == a));

        let mut counters = ScanCounters {
            planned: 10,
            ..Default::default()
        };
        counters.add(
            "Patient",
            &[ScanIssue::new("error", "structure", "Patient.x", "m")],
        );
        let cursor = ScanCursor {
            planned: true,
            types: vec!["Patient".into()],
            after: Some("c1".into()),
            ..Default::default()
        };
        let page = vec![
            failing("Patient", "p1", "structure"),
            failing("Patient", "p2", "code-invalid"),
        ];
        let ack = store
            .checkpoint(&a, "cj1", 1, &cursor, &counters, &page, 3)
            .await
            .unwrap();
        assert_eq!(ack.requested, None);
        // A replayed page (reclaimed worker) is idempotent; the cap holds.
        let page2 = vec![
            failing("Patient", "p2", "code-invalid"),
            failing("Observation", "o1", "structure"),
            failing("Observation", "o2", "structure"),
        ];
        store
            .checkpoint(&a, "cj1", 1, &cursor, &counters, &page2, 3)
            .await
            .unwrap();
        let got = store.get(&a).await.unwrap().unwrap();
        assert_eq!(got.cursor.after.as_deref(), Some("c1"));
        assert_eq!(got.counters.invalid, 1);
        assert_eq!(got.counters.failures_recorded, 3);
        assert_eq!(got.counters.failures_dropped, 1);

        let all = store
            .failures(&a, &FailureFilter::default(), 0, 100)
            .await
            .unwrap();
        assert_eq!(all.total, 3);
        assert_eq!(
            all.items
                .iter()
                .map(|f| format!("{}/{}", f.resource_type, f.resource_id))
                .collect::<Vec<_>>(),
            vec!["Observation/o1", "Patient/p1", "Patient/p2"]
        );
        let by_code = store
            .failures(
                &a,
                &FailureFilter {
                    resource_type: Some("Patient".into()),
                    code: Some("code-invalid".into()),
                },
                0,
                10,
            )
            .await
            .unwrap();
        assert_eq!(by_code.total, 1);
        assert_eq!(by_code.items[0].resource_id, "p2");
        let paged = store
            .failures(&a, &FailureFilter::default(), 1, 1)
            .await
            .unwrap();
        assert_eq!((paged.total, paged.items.len()), (3, 1));
        assert_eq!(paged.items[0].resource_id, "p1");

        // A reclaim bumps the token; the old worker is fenced out.
        store.begin(&a, "cj1", 2).await.unwrap();
        assert_eq!(
            store
                .checkpoint(&a, "cj1", 1, &cursor, &counters, &[], 3)
                .await,
            Err(ScanStoreError::LeaseLost)
        );
        assert_eq!(
            store.begin(&a, "cj1", 2).await,
            Err(ScanStoreError::LeaseLost)
        );

        // Pause request → seen at the next checkpoint → paused.
        store.request(&a, ScanRequest::Pause).await.unwrap();
        let ack = store
            .checkpoint(&a, "cj1", 2, &cursor, &counters, &[], 3)
            .await
            .unwrap();
        assert_eq!(ack.requested, Some(ScanRequest::Pause));
        store
            .finish(&a, "cj1", 2, ScanState::Paused, None)
            .await
            .unwrap();
        let p = store.get(&a).await.unwrap().unwrap();
        assert_eq!(p.state, ScanState::Paused);
        assert_eq!(p.requested, None);
        assert!(p.finished_at.is_none());
        assert!(!store.live().await.unwrap().iter().any(|s| s.id == a));
        // Paused still holds the endpoint's slot.
        assert!(matches!(
            store.insert(&scan(&b, &ep)).await,
            Err(ScanStoreError::Active(_))
        ));
        assert_eq!(
            store.request(&a, ScanRequest::Cancel).await.map(|_| ()),
            Err(ScanStoreError::WrongState(ScanState::Paused))
        );

        // Resume: a new cluster job, tokens start over.
        store
            .transition(&a, &[ScanState::Paused], ScanState::Queued)
            .await
            .unwrap();
        store.attach_job(&a, "cj2").await.unwrap();
        assert_eq!(
            store.begin(&a, "cj1", 3).await,
            Err(ScanStoreError::LeaseLost)
        );
        let r = store.begin(&a, "cj2", 1).await.unwrap();
        assert_eq!(r.cursor.after.as_deref(), Some("c1"));
        assert_eq!(r.counters.invalid, 1);

        // Cancel request, then the worker finishes.
        store.request(&a, ScanRequest::Cancel).await.unwrap();
        store.request(&a, ScanRequest::Pause).await.unwrap();
        assert_eq!(
            store.get(&a).await.unwrap().unwrap().requested,
            Some(ScanRequest::Cancel)
        );
        store
            .finish(&a, "cj2", 1, ScanState::Cancelled, None)
            .await
            .unwrap();
        let c = store.get(&a).await.unwrap().unwrap();
        assert_eq!(c.state, ScanState::Cancelled);
        assert!(c.finished_at.is_some());
        assert_eq!(
            store.finish(&a, "cj2", 1, ScanState::Completed, None).await,
            Err(ScanStoreError::LeaseLost)
        );
        assert_eq!(
            store
                .transition(&a, &[ScanState::Paused], ScanState::Queued)
                .await
                .map(|_| ()),
            Err(ScanStoreError::WrongState(ScanState::Cancelled))
        );

        // The slot is free again; a queued scan can be cancelled directly.
        store.insert(&scan(&b, &ep)).await.unwrap();
        let x = store
            .transition(
                &b,
                &[ScanState::Queued, ScanState::Paused],
                ScanState::Cancelled,
            )
            .await
            .unwrap();
        assert_eq!(x.state, ScanState::Cancelled);
        let listed = store.list(&ep, 10).await.unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].id, b, "newest first");

        // Failed with an error; prune keeps the newest.
        let c3 = format!("{prefix}-c");
        store.insert(&scan(&c3, &ep)).await.unwrap();
        store.attach_job(&c3, "cj3").await.unwrap();
        store.begin(&c3, "cj3", 1).await.unwrap();
        store
            .finish(&c3, "cj3", 1, ScanState::Failed, Some("boom"))
            .await
            .unwrap();
        assert_eq!(
            store.get(&c3).await.unwrap().unwrap().error.as_deref(),
            Some("boom")
        );
        assert_eq!(store.prune(&ep, 1).await.unwrap(), 2);
        let left = store.list(&ep, 10).await.unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].id, c3);
        assert_eq!(
            store
                .failures(&a, &FailureFilter::default(), 0, 10)
                .await
                .unwrap()
                .total,
            0,
            "pruned scans take their failures with them"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn memory_store_conforms() {
        conformance::run(&MemoryScanStore::new(), "mem").await;
    }
}
