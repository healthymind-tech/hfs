//! Shared fixtures: a fake engine over in-memory resources, endpoints, and
//! a service builder.
#![allow(dead_code)]

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use helios_endpoints::{
    Endpoint, EndpointName, EndpointRegistry, EndpointSnapshot, EndpointSpec, FhirRelease,
};
use helios_persistence::core::ClusterJobStore;
use helios_validation_scan::{
    ScanConfig, ScanEngine, ScanIssue, ScanItem, ScanLimits, ScanPage, ScanRequest, ScanService,
    ScanStore,
};
use serde_json::{Value, json};

/// An endpoint (`default` = the root endpoint).
pub fn endpoint(name: &str) -> Endpoint {
    let spec = if name == "default" {
        EndpointSpec::default_endpoint("default", FhirRelease::R4)
    } else {
        EndpointSpec::named(EndpointName::parse(name).unwrap(), name)
    };
    Endpoint {
        id: format!("id-{name}"),
        revision: 1,
        spec,
        created_at: Utc::now(),
        updated_at: Utc::now(),
        created_by: None,
        updated_by: None,
    }
}

/// A registry with the default endpoint and `names`.
pub fn registry(names: &[&str]) -> Arc<EndpointRegistry> {
    let mut eps = vec![endpoint("default")];
    eps.extend(names.iter().map(|n| endpoint(n)));
    Arc::new(EndpointRegistry::new(
        EndpointSnapshot::new(1, eps).unwrap(),
    ))
}

/// A resource: `bad` adds an error, `warn` a warning.
pub fn res(rt: &str, id: &str, bad: bool, warn: bool) -> Value {
    json!({"resourceType": rt, "id": id, "bad": bad, "warn": warn})
}

/// Resources per tenant and type, in storage order (by id).
#[derive(Default)]
pub struct FakeEngine {
    pub data: Mutex<BTreeMap<String, BTreeMap<String, Vec<Value>>>>,
    /// Pages served, per type.
    pub pages: Mutex<BTreeMap<String, usize>>,
    /// After serving page number `n` (1-based, all types), file `request`
    /// on the endpoint's newest scan.
    pub act_at_page: Mutex<Option<(usize, ScanRequest)>>,
    pub served: AtomicUsize,
    pub store: Mutex<Option<Arc<dyn ScanStore>>>,
    pub in_flight: AtomicUsize,
    pub max_in_flight: AtomicUsize,
    pub validate_delay: Mutex<Duration>,
    pub fail_plan: Mutex<bool>,
    /// `(type, id)` keys the package manager "installed".
    pub packaged: Mutex<HashSet<(String, String)>>,
}

impl FakeEngine {
    pub fn put(&self, tenant: &str, resources: Vec<Value>) {
        let mut d = self.data.lock().unwrap();
        for r in resources {
            let rt = r["resourceType"].as_str().unwrap().to_string();
            let v = d.entry(tenant.into()).or_default().entry(rt).or_default();
            v.push(r);
            v.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
        }
    }

    /// `patients` Patients (every 5th bad, every 7th with a warning) and
    /// `observations` Observations (every 3rd bad).
    pub fn seed(&self, tenant: &str, patients: usize, observations: usize) {
        let mut v = Vec::new();
        for i in 0..patients {
            v.push(res("Patient", &format!("p{i:03}"), i % 5 == 0, i % 7 == 0));
        }
        for i in 0..observations {
            v.push(res("Observation", &format!("o{i:03}"), i % 3 == 0, false));
        }
        self.put(tenant, v);
    }
}

#[async_trait]
impl ScanEngine for FakeEngine {
    fn settings(&self, endpoint: &Endpoint) -> Value {
        json!({"endpoint": endpoint.name(), "mode": "enforce"})
    }

    async fn plan(
        &self,
        endpoint: &Endpoint,
        requested: &[String],
        _until: DateTime<Utc>,
    ) -> Result<Vec<(String, u64)>, String> {
        if *self.fail_plan.lock().unwrap() {
            return Err("storage is down".into());
        }
        let d = self.data.lock().unwrap();
        let Some(types) = d.get(endpoint.tenant_id()) else {
            return Ok(Vec::new());
        };
        Ok(types
            .iter()
            .filter(|(t, _)| requested.is_empty() || requested.contains(t))
            .map(|(t, v)| (t.clone(), v.len() as u64))
            .collect())
    }

    async fn page(
        &self,
        endpoint: &Endpoint,
        resource_type: &str,
        cursor: Option<&str>,
        _until: DateTime<Utc>,
        limit: u32,
    ) -> Result<ScanPage, String> {
        *self
            .pages
            .lock()
            .unwrap()
            .entry(resource_type.to_string())
            .or_default() += 1;
        let all: Vec<Value> = self
            .data
            .lock()
            .unwrap()
            .get(endpoint.tenant_id())
            .and_then(|t| t.get(resource_type))
            .cloned()
            .unwrap_or_default();
        let after = cursor.unwrap_or("");
        let rest: Vec<Value> = all
            .into_iter()
            .filter(|r| r["id"].as_str().unwrap() > after)
            .collect();
        let more = rest.len() > limit as usize;
        let items: Vec<ScanItem> = rest
            .into_iter()
            .take(limit as usize)
            .map(|r| ScanItem {
                id: r["id"].as_str().unwrap().to_string(),
                version_id: Some("1".into()),
                resource: Some(r),
            })
            .collect();
        let next = more.then(|| items.last().unwrap().id.clone());
        let n = self.served.fetch_add(1, Ordering::SeqCst) + 1;
        let act = *self.act_at_page.lock().unwrap();
        if let Some((at, request)) = act
            && at == n
        {
            let store = self.store.lock().unwrap().clone().unwrap();
            let scan = store.list(&endpoint.id, 1).await.unwrap().remove(0);
            store.request(&scan.id, request).await.unwrap();
        }
        Ok(ScanPage { items, next })
    }

    async fn package_resources(
        &self,
        _endpoint: &Endpoint,
    ) -> Result<HashSet<(String, String)>, String> {
        Ok(self.packaged.lock().unwrap().clone())
    }

    async fn validate(
        &self,
        _endpoint: Arc<Endpoint>,
        resource_type: &str,
        resource: Value,
    ) -> Vec<ScanIssue> {
        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_in_flight.fetch_max(now, Ordering::SeqCst);
        let delay = *self.validate_delay.lock().unwrap();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        let mut issues = Vec::new();
        if resource["bad"] == true {
            issues.push(ScanIssue::new(
                "error",
                "structure",
                format!("{resource_type}.bad[0]"),
                "bad is not allowed",
            ));
            issues.push(ScanIssue::new(
                "error",
                "code-invalid",
                format!("{resource_type}.code"),
                "unknown code",
            ));
        }
        if resource["warn"] == true {
            issues.push(ScanIssue::new(
                "warning",
                "invalid",
                resource_type.to_string(),
                "best practice",
            ));
        }
        issues
    }
}

/// Fast test configuration: no throttle, small pages, short lease.
pub fn config() -> ScanConfig {
    ScanConfig {
        enabled: false,
        defaults: ScanLimits {
            concurrency: 2,
            page_size: 10,
            max_per_second: 0,
            issues_per_resource: 10,
            max_failures: 10_000,
        },
        lease: Duration::from_millis(300),
        heartbeat: Duration::from_millis(50),
        idle_poll: Duration::from_millis(20),
        ..ScanConfig::default()
    }
}

/// A service over `store` and `cluster` with `engine` installed (workers
/// are driven by hand: `config().enabled` is false).
pub fn service(
    store: Arc<dyn ScanStore>,
    cluster: Arc<dyn ClusterJobStore>,
    engine: Arc<FakeEngine>,
    names: &[&str],
    instance: &str,
) -> Arc<ScanService> {
    *engine.store.lock().unwrap() = Some(store.clone());
    let s = Arc::new(ScanService::new(
        store,
        cluster,
        registry(names),
        config(),
        instance,
    ));
    assert!(s.set_engine(engine));
    s
}

pub mod scenarios;
