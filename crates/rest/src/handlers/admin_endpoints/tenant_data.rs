//! The data side of an endpoint's lifecycle: what its tenant holds, which
//! other endpoints use that tenant, leftover data of deleted endpoints, and
//! the duplicate target check.
//!
//! Deleting an endpoint either purges its tenant or keeps the data (for a
//! later re-attach). Kept data outlives the endpoint: the tenant is free to
//! bind again, but a copy into it would collide with the rows already there.
//! [`AdminEndpointsState::duplicate_target`] finds that before a duplicate
//! starts, and [`AdminEndpointsState::leftover_tenants`] lists it so it can
//! be purged ([`AdminEndpointsState::purge_leftover`]).
//!
//! A tenant is purged only when no live endpoint is bound to it. v1 binds
//! one endpoint per tenant (design D-3), but the rule is checked on every
//! purge path rather than assumed.

use std::collections::BTreeMap;

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use helios_endpoints::{Actor, Endpoint, EndpointStatus};
use serde::Serialize;

use super::AdminEndpointsState;
use super::audit::PurgeEvent;
use super::error::{ApiError, ApiResult, TenantHoldsData};
use super::hooks::TenantStats;

/// How many deleted endpoints' tenants [`AdminEndpointsState::leftover_tenants`]
/// counts (newest deletions first): one storage count each.
pub const LEFTOVER_SCAN_LIMIT: usize = 25;

/// What an endpoint's tenant holds and who else uses it (the delete dialog).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantUsage {
    /// The endpoint.
    pub endpoint: String,
    /// Its tenant.
    pub tenant: String,
    /// Counts by type, total, last write; `None` when this server cannot
    /// count (no storage hook).
    pub stats: Option<TenantStats>,
    /// Other live endpoints bound to the same tenant. Non-empty: the data
    /// cannot be purged with this endpoint.
    pub shared_with: Vec<String>,
    /// Sync / duplication jobs with this endpoint as source or target:
    /// deleting the endpoint removes them.
    pub sync_jobs: Vec<String>,
}

impl TenantUsage {
    /// Whether deleting the endpoint may purge its data.
    pub fn purge_allowed(&self) -> bool {
        self.shared_with.is_empty()
    }
}

/// Data a deleted endpoint left in its tenant.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LeftoverTenant {
    /// The tenant.
    pub tenant: String,
    /// Deleted endpoints that were bound to it, newest first.
    pub endpoints: Vec<String>,
    /// When the newest of them was deleted.
    pub deleted_at: DateTime<Utc>,
    /// Current resources by type.
    pub resources: BTreeMap<String, u64>,
    /// Sum of `resources`.
    pub total: u64,
}

/// Where a duplicate would put its data ([`AdminEndpointsState::duplicate_target`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DuplicateTarget {
    /// Nothing in the tenant: go ahead.
    Clean,
    /// A live endpoint is bound to the tenant.
    InUse {
        /// The tenant.
        tenant: String,
        /// That endpoint.
        by: String,
    },
    /// The tenant holds data (leftover of a deleted endpoint, or of none).
    HoldsData(TenantHoldsData),
}

/// Live endpoints other than `except` bound to `tenant`.
pub fn sharers(endpoints: &[Endpoint], tenant: &str, except: &str) -> Vec<String> {
    endpoints
        .iter()
        .filter(|e| e.spec.status != EndpointStatus::Deleted)
        .filter(|e| e.name() != except && e.tenant_id() == tenant)
        .map(|e| e.name().to_string())
        .collect()
}

/// Deleted endpoints bound to `tenant`, newest deletion first.
fn deleted_on(endpoints: &[Endpoint], tenant: &str) -> Vec<String> {
    let mut gone: Vec<&Endpoint> = endpoints
        .iter()
        .filter(|e| e.spec.status == EndpointStatus::Deleted && e.tenant_id() == tenant)
        .collect();
    gone.sort_by_key(|e| std::cmp::Reverse(e.updated_at));
    let mut names: Vec<String> = Vec::new();
    for e in gone {
        if !names.iter().any(|n| n == e.name()) {
            names.push(e.name().to_string());
        }
    }
    names
}

impl AdminEndpointsState {
    /// Counts of `tenant`, when this server can count.
    async fn tenant_counts(&self, tenant: &str) -> ApiResult<Option<TenantStats>> {
        match &self.inner().tenant_ops {
            Some(ops) => ops.stats(tenant).await.map(Some),
            None => Ok(None),
        }
    }

    /// What `name`'s tenant holds and which other live endpoints use it.
    pub async fn tenant_usage(&self, name: &str) -> ApiResult<TenantUsage> {
        let e = self.get_endpoint(name).await?;
        let all = self.inner().store.list(false).await?;
        let tenant = e.tenant_id().to_string();
        let sync_jobs = self
            .inner()
            .duplicate
            .jobs_touching(e.name())
            .await
            .unwrap_or_default();
        Ok(TenantUsage {
            endpoint: e.name().to_string(),
            sync_jobs,
            shared_with: sharers(&all, &tenant, e.name()),
            stats: self.tenant_counts(&tenant).await?,
            tenant,
        })
    }

    /// The tenant a duplicate named `name` would be bound to (its own
    /// name), checked before anything is created.
    pub async fn duplicate_target(&self, name: &str) -> ApiResult<DuplicateTarget> {
        let all = self.inner().store.list(true).await?;
        if let Some(by) = sharers(&all, name, "").into_iter().next() {
            return Ok(DuplicateTarget::InUse {
                tenant: name.to_string(),
                by,
            });
        }
        let total = match self.tenant_counts(name).await? {
            Some(s) => s.total,
            None => return Ok(DuplicateTarget::Clean),
        };
        if total == 0 {
            return Ok(DuplicateTarget::Clean);
        }
        Ok(DuplicateTarget::HoldsData(TenantHoldsData {
            tenant: name.to_string(),
            resources: total,
            deleted_endpoints: deleted_on(&all, name),
        }))
    }

    /// Tenants of deleted endpoints that still hold data and that no live
    /// endpoint uses, newest deletion first. Counts at most
    /// [`LEFTOVER_SCAN_LIMIT`] tenants; empty when this server cannot count.
    pub async fn leftover_tenants(&self) -> ApiResult<Vec<LeftoverTenant>> {
        if self.inner().tenant_ops.is_none() {
            return Ok(Vec::new());
        }
        let all = self.inner().store.list(true).await?;
        let mut deleted: Vec<&Endpoint> = all
            .iter()
            .filter(|e| e.spec.status == EndpointStatus::Deleted)
            .filter(|e| sharers(&all, e.tenant_id(), "").is_empty())
            .collect();
        deleted.sort_by_key(|e| std::cmp::Reverse(e.updated_at));
        let mut out: Vec<LeftoverTenant> = Vec::new();
        let mut seen: Vec<&str> = Vec::new();
        for e in deleted {
            if seen.contains(&e.tenant_id()) {
                continue;
            }
            seen.push(e.tenant_id());
            if seen.len() > LEFTOVER_SCAN_LIMIT {
                break;
            }
            let Some(stats) = self.tenant_counts(e.tenant_id()).await? else {
                continue;
            };
            if stats.total == 0 {
                continue;
            }
            out.push(LeftoverTenant {
                tenant: e.tenant_id().to_string(),
                endpoints: deleted_on(&all, e.tenant_id()),
                deleted_at: e.updated_at,
                resources: stats.resources,
                total: stats.total,
            });
        }
        Ok(out)
    }

    /// The copy of a duplicated endpoint failed because its tenant already
    /// held data (leftover of a deleted endpoint): purge that tenant and
    /// retry the copy. Only while the endpoint is still `provisioning`, its
    /// copy failed or was cancelled, and no other live endpoint uses the
    /// tenant. Audited as a `destroy` event. Returns the resources removed.
    pub async fn purge_and_retry_provisioning(&self, name: &str, actor: &Actor) -> ApiResult<u64> {
        let e = self.get_endpoint(name).await?;
        let refuse = |m: String| ApiError::new(StatusCode::CONFLICT, "business-rule", m);
        if e.spec.status != EndpointStatus::Provisioning {
            return Err(refuse(format!(
                "endpoint {name} is not provisioning; its data is purged by deleting it"
            )));
        }
        let state = self
            .inner()
            .duplicate
            .provisioning(name)
            .await?
            .and_then(|v| v.get("state").and_then(|s| s.as_str()).map(str::to_string))
            .unwrap_or_default();
        if state != "failed" && state != "cancelled" {
            return Err(refuse(format!(
                "the copy into endpoint {name} has not failed (state {state:?}); nothing to retry"
            )));
        }
        let all = self.inner().store.list(false).await?;
        if let Some(by) = sharers(&all, e.tenant_id(), name).into_iter().next() {
            return Err(refuse(format!(
                "tenant {} is also used by endpoint {by}; it is not purged",
                e.tenant_id()
            )));
        }
        let ops = self.inner().tenant_ops.clone().ok_or_else(|| {
            ApiError::not_implemented("tenant purge is not available in this server")
        })?;
        let tenant = e.tenant_id().to_string();
        let n = match ops.purge(&tenant).await {
            Ok(n) => n,
            Err(err) => {
                self.inner()
                    .audit
                    .record_purge(
                        actor,
                        PurgeEvent {
                            outcome: "8",
                            endpoint: Some(name),
                            tenant: &tenant,
                            removed: 0,
                            description: format!(
                                "purge of the leftover data in tenant {tenant} before retrying the copy into {name} failed: {err}"
                            ),
                        },
                    )
                    .await;
                return Err(err);
            }
        };
        self.inner()
            .audit
            .record_purge(
                actor,
                PurgeEvent {
                    outcome: "0",
                    endpoint: Some(name),
                    tenant: &tenant,
                    removed: n,
                    description: format!(
                        "purged leftover data in tenant {tenant} ({n} resources) to retry the copy into {name}"
                    ),
                },
            )
            .await;
        self.inner()
            .duplicate
            .retry_provisioning(name, actor)
            .await?;
        Ok(n)
    }

    /// Purges the leftover data of a deleted endpoint in `tenant`. Refused
    /// (`409`) while a live endpoint is bound to the tenant, and (`404`) for
    /// a tenant no endpoint was ever bound to — legacy `X-Tenant-ID` data is
    /// purged on purpose through `DELETE /admin/tenants/{id}?purge=true`.
    /// Audited as a `destroy` event. Returns the resources removed.
    pub async fn purge_leftover(&self, tenant: &str, actor: &Actor) -> ApiResult<u64> {
        let ops = self.inner().tenant_ops.clone().ok_or_else(|| {
            ApiError::not_implemented("tenant purge is not available in this server")
        })?;
        let all = self.inner().store.list(true).await?;
        if let Some(by) = sharers(&all, tenant, "").into_iter().next() {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "business-rule",
                format!(
                    "tenant {tenant} is in use by endpoint {by}; its data is not leftover. \
                     Delete that endpoint with its data instead."
                ),
            ));
        }
        let endpoints = deleted_on(&all, tenant);
        let Some(endpoint) = endpoints.first() else {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "not-found",
                format!("no deleted endpoint was bound to tenant {tenant}"),
            ));
        };
        match ops.purge(tenant).await {
            Ok(n) => {
                self.inner()
                    .audit
                    .record_purge(
                        actor,
                        PurgeEvent {
                            outcome: "0",
                            endpoint: Some(endpoint),
                            tenant,
                            removed: n,
                            description: format!(
                                "purged leftover data of deleted endpoint {endpoint} in tenant {tenant} ({n} resources)"
                            ),
                        },
                    )
                    .await;
                Ok(n)
            }
            Err(e) => {
                self.inner()
                    .audit
                    .record_purge(
                        actor,
                        PurgeEvent {
                            outcome: "8",
                            endpoint: Some(endpoint),
                            tenant,
                            removed: 0,
                            description: format!(
                                "purge of leftover data of deleted endpoint {endpoint} in tenant {tenant} failed: {e}"
                            ),
                        },
                    )
                    .await;
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use helios_endpoints::{EndpointName, EndpointSpec, StorageBinding};

    fn ep(name: &str, tenant: &str, status: EndpointStatus, minute: u32) -> Endpoint {
        let mut spec = EndpointSpec::named(EndpointName::parse(name).unwrap(), name);
        spec.storage = StorageBinding::Tenant {
            tenant_id: tenant.into(),
        };
        spec.status = status;
        let at = chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 12, 2, 10, minute, 0).unwrap();
        Endpoint {
            id: format!("id-{name}-{minute}"),
            revision: 1,
            spec,
            created_at: at,
            updated_at: at,
            created_by: None,
            updated_by: None,
        }
    }

    #[test]
    fn sharers_are_the_other_live_endpoints_of_the_tenant() {
        let all = vec![
            ep("a", "t", EndpointStatus::Enabled, 1),
            ep("b", "t", EndpointStatus::Disabled, 2),
            ep("c", "t", EndpointStatus::Deleted, 3),
            ep("d", "u", EndpointStatus::Enabled, 4),
        ];
        assert_eq!(sharers(&all, "t", "a"), vec!["b".to_string()]);
        assert_eq!(sharers(&all, "t", ""), vec!["a".to_string(), "b".into()]);
        assert!(sharers(&all, "u", "d").is_empty());
        assert!(sharers(&all, "nobody", "").is_empty());
        let usage = TenantUsage {
            endpoint: "a".into(),
            tenant: "t".into(),
            stats: None,
            shared_with: sharers(&all, "t", "a"),
            sync_jobs: vec![],
        };
        assert!(!usage.purge_allowed());
    }

    #[test]
    fn deleted_endpoints_are_listed_newest_first_once() {
        let all = vec![
            ep("old", "t", EndpointStatus::Deleted, 1),
            ep("new", "t", EndpointStatus::Deleted, 9),
            ep("new", "t", EndpointStatus::Deleted, 5),
            ep("live", "t", EndpointStatus::Enabled, 7),
        ];
        assert_eq!(deleted_on(&all, "t"), vec!["new".to_string(), "old".into()]);
    }
}
