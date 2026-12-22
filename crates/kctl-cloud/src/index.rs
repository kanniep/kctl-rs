//! Fleet-index contract: one search interface over GCP CAI, AWS Resource
//! Explorer 2 (+ RGTA fallback), Azure Resource Graph, and HWC Config RMS.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::CloudError;
use crate::provider::CloudProvider;
use crate::scope::{CloudScopeTree, CloudScopeWarning, FleetScope, ScanTarget};
use crate::view::BoxFuture;

/// One fleet-discovery hit. Provider-specific payload (CAI versioned asset,
/// RE2 Resource, ARG row, RMS ResourceEntity) rides in `provider_data`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceLocator {
    pub provider: CloudProvider,
    /// GCP project id/number | AWS account id | Azure subscription id | HWC project/EP id.
    pub account: String,
    /// Region or location (`""` for global resources).
    pub region: String,
    /// Provider-qualified type (e.g. `run.googleapis.com/Service`,
    /// `ec2:instance`, `microsoft.compute/virtualmachines`, `ecs.cloudservers`).
    pub resource_type: String,
    pub name: String,
    /// Native resource identifier (ARN / ARM ID / full resource name / RMS id).
    pub id: String,
    pub tags: BTreeMap<String, String>,
    /// Raw provider payload for adapter-specific enrichment.
    pub provider_data: Value,
}

/// Fleet search filter.
#[derive(Debug, Clone, Default)]
pub struct FleetFilter {
    /// Provider-qualified resource types; empty = all types.
    pub resource_types: Vec<String>,
    /// Provider-native query syntax (CAI query / RE2 query string / ARG KQL / RMS SQL).
    pub query: Option<String>,
    /// Tag/label equality filters (`None` value = key exists).
    pub tags: Vec<(String, Option<String>)>,
}

/// Fleet-index search outcome preserving partial results, non-fatal per-root
/// warnings (invariant #2), and index completeness (e.g. RE2 `Count.Complete`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetSearchBatch {
    pub items: Vec<ResourceLocator>,
    pub warnings: Vec<CloudScopeWarning>,
    /// `false` when the upstream index reports incomplete indexing or skipped
    /// scopes, signaling callers that fallback hydration may find additional items.
    pub complete: bool,
}

impl Default for FleetSearchBatch {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            warnings: Vec::new(),
            complete: true,
        }
    }
}

impl FleetSearchBatch {
    /// Deduplicated, sorted 2D `(account, region)` scan targets for live hydration.
    ///
    /// Resolves account aliases (such as GCP project numbers) via `scope` and
    /// drops unresolved `"unknown"` sentinels. When `include_region` is `false`
    /// (for project-wide wildcard APIs), collapses targets to account-only.
    pub fn matched_targets(&self, scope: &CloudScopeTree, include_region: bool) -> Vec<ScanTarget> {
        let mut out = BTreeSet::new();
        for item in &self.items {
            let acct = scope.account_id_for(&item.account);
            if acct.is_empty() || acct == "unknown" {
                continue;
            }
            if include_region && !item.region.is_empty() && item.region != "global" {
                out.insert(ScanTarget::regional(acct, &item.region));
            } else {
                out.insert(ScanTarget::account_only(acct));
            }
        }
        out.into_iter().collect()
    }
}

/// Object-safe fleet-wide resource search across a resolved scope.
pub trait FleetIndex: Send + Sync {
    fn provider(&self) -> CloudProvider;

    /// Search resources across `roots`. Denied sibling roots must be recorded
    /// in [`FleetSearchBatch::warnings`] rather than aborting the whole search.
    fn search<'a>(
        &'a self,
        roots: &'a [FleetScope],
        filter: &'a FleetFilter,
    ) -> BoxFuture<'a, Result<FleetSearchBatch, CloudError>>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope::AccountNode;

    // Compile-time dyn-compatibility check.
    const _: fn(&dyn FleetIndex) = |_| {};

    fn loc(account: &str, region: &str) -> ResourceLocator {
        ResourceLocator {
            provider: CloudProvider::Aws,
            account: account.into(),
            region: region.into(),
            resource_type: "ec2:instance".into(),
            name: "i-1".into(),
            id: "arn:aws:ec2:us-east-1:111:instance/i-1".into(),
            tags: BTreeMap::new(),
            provider_data: Value::Null,
        }
    }

    #[test]
    fn matched_targets_resolves_aliases_and_preserves_2d_regions() {
        let scope = CloudScopeTree {
            provider: Some(CloudProvider::Aws),
            roots: vec![],
            accounts: vec![AccountNode {
                id: "acct-prod".into(),
                aliases: vec!["111".into()],
                display_name: "prod".into(),
                ancestry_path: vec![],
                ancestry_ids: vec![],
                tags: BTreeMap::new(),
                inferred_mode: None,
                status: "ACTIVE".into(),
                provider_data: Value::Null,
            }],
            fleet_roots: vec![],
            warnings: vec![],
        };
        let batch = FleetSearchBatch {
            items: vec![
                loc("111", "us-east-1"),
                loc("111", "us-east-1"),
                loc("111", "global"),
                loc("unknown", "us-west-2"),
            ],
            warnings: vec![],
            complete: true,
        };
        let regional = batch.matched_targets(&scope, true);
        assert_eq!(
            regional,
            vec![
                ScanTarget::account_only("acct-prod"),
                ScanTarget::regional("acct-prod", "us-east-1"),
            ]
        );

        let collapsed = batch.matched_targets(&scope, false);
        assert_eq!(collapsed, vec![ScanTarget::account_only("acct-prod")]);
        assert!(FleetSearchBatch::default().complete);
    }
}
