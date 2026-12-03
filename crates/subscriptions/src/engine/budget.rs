//! The resident-notification budget of the local (non-clustered) delivery
//! path (upstream #2018 limits, #2863 tenant share).
//!
//! In local mode a matched event is delivered inline, retries and their
//! backoff sleeps included, by the task that evaluated it. Each such delivery
//! is *resident* until it finishes. The budget bounds how many may be resident
//! at once — globally (`max_pending_notifications`) and per tenant (the
//! tenant's share, `max_pending_notifications_per_tenant`) — so one tenant
//! whose receivers fail or hang, holding its notifications through every
//! retry sleep, cannot shed every other tenant's notifications. A delivery
//! that does not fit is shed (logged and counted), as upstream's scheduler
//! sheds a new notification when its queue is full.
//!
//! Cluster mode delivers push channels from the durable outbox, which is
//! bounded by its workers, and is not gated here.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Why a notification was shed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shed {
    /// The global budget is full.
    Global,
    /// The tenant's share of the budget is full.
    Tenant,
}

#[derive(Debug, Default)]
struct Inner {
    resident: usize,
    per_tenant: HashMap<String, usize>,
    dropped_global_full: u64,
    dropped_tenant_full: u64,
}

/// Counters for [`super::DispatchSnapshot`].
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct BudgetCounters {
    pub resident: usize,
    pub dropped_global_full: u64,
    pub dropped_tenant_full: u64,
}

/// The budget; cheap to clone (shared state).
#[derive(Debug, Clone)]
pub(crate) struct NotificationBudget {
    global: usize,
    tenant_share: usize,
    inner: Arc<Mutex<Inner>>,
}

/// One resident notification; frees its place when dropped.
#[derive(Debug)]
pub(crate) struct Resident {
    tenant: String,
    inner: Arc<Mutex<Inner>>,
}

impl Drop for Resident {
    fn drop(&mut self) {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.resident = inner.resident.saturating_sub(1);
        if let Some(count) = inner.per_tenant.get_mut(&self.tenant) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                inner.per_tenant.remove(&self.tenant);
            }
        }
    }
}

impl NotificationBudget {
    pub(crate) fn new(global: usize, tenant_share: usize) -> Self {
        Self {
            global: global.max(1),
            tenant_share: tenant_share.clamp(1, global.max(1)),
            inner: Arc::default(),
        }
    }

    /// Takes a place for one notification of `tenant`, or says why not.
    pub(crate) fn reserve(&self, tenant: &str) -> Result<Resident, Shed> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if inner.resident >= self.global {
            inner.dropped_global_full += 1;
            return Err(Shed::Global);
        }
        let held = inner.per_tenant.get(tenant).copied().unwrap_or(0);
        if held >= self.tenant_share {
            inner.dropped_tenant_full += 1;
            return Err(Shed::Tenant);
        }
        inner.resident += 1;
        *inner.per_tenant.entry(tenant.to_string()).or_insert(0) += 1;
        Ok(Resident {
            tenant: tenant.to_string(),
            inner: Arc::clone(&self.inner),
        })
    }

    pub(crate) fn counters(&self) -> BudgetCounters {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        BudgetCounters {
            resident: inner.resident,
            dropped_global_full: inner.dropped_global_full,
            dropped_tenant_full: inner.dropped_tenant_full,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One tenant filling its share cannot shed another tenant (#2863).
    #[test]
    fn a_tenant_is_held_to_its_share_and_others_still_fit() {
        let budget = NotificationBudget::new(4, 2);
        let a1 = budget.reserve("a").unwrap();
        let _a2 = budget.reserve("a").unwrap();
        assert_eq!(budget.reserve("a").unwrap_err(), Shed::Tenant);
        let _b1 = budget.reserve("b").unwrap();
        let _b2 = budget.reserve("b").unwrap();
        // Global budget full now.
        assert_eq!(budget.reserve("c").unwrap_err(), Shed::Global);
        drop(a1);
        assert!(budget.reserve("c").is_ok());
        let c = budget.counters();
        assert_eq!(c.dropped_tenant_full, 1);
        assert_eq!(c.dropped_global_full, 1);
    }

    #[test]
    fn dropping_every_resident_empties_the_budget() {
        let budget = NotificationBudget::new(2, 2);
        let held: Vec<_> = (0..2).map(|_| budget.reserve("a").unwrap()).collect();
        drop(held);
        assert_eq!(budget.counters().resident, 0);
        assert!(budget.reserve("a").is_ok());
    }
}
