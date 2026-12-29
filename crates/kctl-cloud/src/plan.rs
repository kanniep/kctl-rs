//! Dry-run mutation planning types shared by CLI, TUI, AI agent, and all clouds
//! (invariant #3: safe by default).
//!
//! Field names on [`ResourceId`] (`project`, `location`, `full_name`) preserve
//! 100% JSON compatibility with existing GCP `--json` outputs; cloud-neutral
//! constructors and accessors (`account`, `region`, `native_id`) sit alongside.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::provider::CloudProvider;

/// Stable identity of one cloud resource across scopes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ResourceId {
    /// Optional provider tag. Omitted when `None` so legacy GCP `--json` plans
    /// remain byte-identical; [`Self::effective_provider`] defaults `None` to GCP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<CloudProvider>,
    /// Adapter/service kind (e.g. `cai | run | sql | ec2 | rds | vm | ecs`).
    pub service: String,
    /// Tenant unit: GCP project | AWS account | Azure subscription | HWC project/EP.
    pub project: String,
    /// Region or location (`""` for global resources).
    pub location: String,
    /// Short resource name or instance identifier.
    pub name: String,
    /// Provider-native identifier (GCP full resource name | AWS ARN | Azure ARM ID | HWC URN).
    pub full_name: String,
}

impl ResourceId {
    /// Construct a provider-tagged resource identifier using cloud-neutral terms.
    pub fn for_provider(
        provider: CloudProvider,
        service: impl Into<String>,
        account: impl Into<String>,
        region: impl Into<String>,
        name: impl Into<String>,
        native_id: impl Into<String>,
    ) -> Self {
        Self {
            provider: Some(provider),
            service: service.into(),
            project: account.into(),
            location: region.into(),
            name: name.into(),
            full_name: native_id.into(),
        }
    }

    /// Provider for this resource (defaults legacy untagged GCP IDs to [`CloudProvider::Gcp`]).
    pub fn effective_provider(&self) -> CloudProvider {
        self.provider.unwrap_or(CloudProvider::Gcp)
    }

    /// Neutral alias for [`Self::project`] (account / subscription / project).
    pub fn account(&self) -> &str {
        &self.project
    }

    /// Neutral alias for [`Self::location`].
    pub fn region(&self) -> &str {
        &self.location
    }

    /// Neutral alias for [`Self::full_name`] (ARN / ARM ID / full resource name / URN).
    pub fn native_id(&self) -> &str {
        &self.full_name
    }

    /// Compact display key: `account/region/name` (region omitted when empty).
    pub fn display_key(&self) -> String {
        if self.location.is_empty() {
            format!("{}/{}", self.project, self.name)
        } else {
            format!("{}/{}/{}", self.project, self.location, self.name)
        }
    }
}

/// One field-level `before -> after` diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldDiff {
    pub field: String,
    pub before: String,
    pub after: String,
}

/// Per-resource planning outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "disposition", rename_all = "snake_case")]
pub enum ChangeDisposition {
    WillChange,
    Unchanged,
    NotApplicable { reason: String },
}

/// One planned mutation against one resource (computed before any write).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedChange {
    pub resource_id: ResourceId,
    pub action: String,
    #[serde(flatten)]
    pub disposition: ChangeDisposition,
    pub fields: Vec<FieldDiff>,
}

/// Execution knobs for `apply_mutation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApplyOptions {
    pub concurrency: usize,
    pub wait: bool,
    pub poll_interval: Duration,
    pub timeout: Duration,
    /// When true, apply returns a dry-run report without dispatching writes.
    pub dry_run: bool,
}

impl Default for ApplyOptions {
    fn default() -> Self {
        Self {
            concurrency: 4,
            wait: true,
            poll_interval: Duration::from_secs(5),
            timeout: Duration::from_secs(1800),
            dry_run: false,
        }
    }
}

/// Aggregate per-resource and fleet timing for completed mutations.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TimingStats {
    pub total_wall_seconds: f64,
    pub completed_count: usize,
    pub min_seconds: Option<f64>,
    pub avg_seconds: Option<f64>,
    pub max_seconds: Option<f64>,
}

/// Result envelope for a batch mutation (dry-run or applied).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BatchMutationReport {
    pub service: String,
    pub dry_run: bool,
    pub counts: BTreeMap<String, usize>,
    pub results: Vec<serde_json::Value>,
    pub warnings: Vec<String>,
    pub timing: Option<TimingStats>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_gcp_resource_id_omits_provider_in_json() {
        let rid = ResourceId {
            provider: None,
            service: "run".into(),
            project: "proj-a".into(),
            location: "asia-southeast1".into(),
            name: "api".into(),
            full_name: "projects/proj-a/locations/asia-southeast1/services/api".into(),
        };
        assert_eq!(rid.effective_provider(), CloudProvider::Gcp);
        assert_eq!(rid.display_key(), "proj-a/asia-southeast1/api");
        let val = serde_json::to_value(&rid).unwrap();
        assert!(val.get("provider").is_none());
        let parsed: ResourceId = serde_json::from_value(val).unwrap();
        assert_eq!(parsed, rid);
    }

    #[test]
    fn provider_tagged_resource_id_and_global_display_key() {
        let rid = ResourceId::for_provider(
            CloudProvider::Aws,
            "s3",
            "123456789012",
            "",
            "logs-bucket",
            "arn:aws:s3:::logs-bucket",
        );
        assert_eq!(rid.effective_provider(), CloudProvider::Aws);
        assert_eq!(rid.account(), "123456789012");
        assert_eq!(rid.region(), "");
        assert_eq!(rid.native_id(), "arn:aws:s3:::logs-bucket");
        assert_eq!(rid.display_key(), "123456789012/logs-bucket");
        let val = serde_json::to_value(&rid).unwrap();
        assert_eq!(val["provider"], "aws");
    }

    #[test]
    fn apply_options_defaults() {
        let opts = ApplyOptions::default();
        assert_eq!(opts.concurrency, 4);
        assert!(opts.wait);
        assert_eq!(opts.poll_interval, Duration::from_secs(5));
        assert_eq!(opts.timeout, Duration::from_secs(1800));
        assert!(!opts.dry_run);
    }
}
