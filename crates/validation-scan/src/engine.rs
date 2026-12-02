//! What the scan needs from the server: the endpoint's stored resources and
//! its validator. The REST layer implements [`ScanEngine`] over the server's
//! storage and validation service (`helios_rest::validation_scan`); tests
//! use fakes.

use std::collections::HashSet;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use helios_endpoints::Endpoint;
use serde_json::Value;

use crate::model::ScanIssue;

/// One stored resource to validate.
#[derive(Debug, Clone)]
pub struct ScanItem {
    /// Logical id.
    pub id: String,
    /// `meta.versionId`.
    pub version_id: Option<String>,
    /// The resource, `None` when the stored row could not be parsed.
    pub resource: Option<Value>,
}

/// One page of a type.
#[derive(Debug, Clone, Default)]
pub struct ScanPage {
    /// Resources, in storage order.
    pub items: Vec<ScanItem>,
    /// Cursor of the next page; `None` after the last page.
    pub next: Option<String>,
}

/// The server side of a scan.
#[async_trait]
pub trait ScanEngine: Send + Sync {
    /// The validator settings `endpoint` uses in enforce mode, as shown to
    /// operators and stored with each scan (JSON object).
    fn settings(&self, endpoint: &Endpoint) -> Value;

    /// The types to scan (`requested` empty = every type with current
    /// resources) and how many current resources each holds, last updated
    /// at or before `until`.
    async fn plan(
        &self,
        endpoint: &Endpoint,
        requested: &[String],
        until: DateTime<Utc>,
    ) -> Result<Vec<(String, u64)>, String>;

    /// The next page of current resources of `resource_type` after
    /// `cursor`, last updated at or before `until`.
    async fn page(
        &self,
        endpoint: &Endpoint,
        resource_type: &str,
        cursor: Option<&str>,
        until: DateTime<Utc>,
        limit: u32,
    ) -> Result<ScanPage, String>;

    /// The `(resource type, id)` keys of the resources the IG package
    /// manager installed into `endpoint`'s storage (not the ones that were
    /// there before a package also shipped them). A scan with
    /// `excludePackageResources` skips them. Default: none.
    async fn package_resources(
        &self,
        _endpoint: &Endpoint,
    ) -> Result<HashSet<(String, String)>, String> {
        Ok(HashSet::new())
    }

    /// Validates one resource exactly as an enforce-mode write to
    /// `endpoint` would, returning every issue (an empty list = valid).
    async fn validate(
        &self,
        endpoint: Arc<Endpoint>,
        resource_type: &str,
        resource: Value,
    ) -> Vec<ScanIssue>;
}
