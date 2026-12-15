//! Dry-run mutation planning types shared by CLI and TUI (invariant: safe by default).

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Stable identity of one GCP resource across scopes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ResourceId {
    /// Adapter kind: cai | run | sql | redis | alloydb.
    pub service: String,
    pub project: String,
    pub location: String,
    pub name: String,
    /// Full GCP resource name (e.g. projects/p/locations/l/instances/i).
    pub full_name: String,
}

impl ResourceId {
    /// Compact display key: project/location/name (location omitted when empty).
    pub fn display_key(&self) -> String {
        if self.location.is_empty() {
            format!("{}/{}", self.project, self.name)
        } else {
            format!("{}/{}/{}", self.project, self.location, self.name)
        }
    }
}

/// One field-level before -> after diff.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldDiff {
    pub field: String,
    pub before: String,
    pub after: String,
}

/// Per-resource planning outcome.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "disposition", rename_all = "snake_case")]
pub enum ChangeDisposition {
    WillChange,
    Unchanged,
    NotApplicable { reason: String },
}

/// One planned mutation against one resource (computed before any write).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlannedChange {
    pub resource_id: ResourceId,
    pub action: String,
    #[serde(flatten)]
    pub disposition: ChangeDisposition,
    pub fields: Vec<FieldDiff>,
}

/// Execution knobs for apply_mutation.
#[derive(Debug, Clone, Copy)]
pub struct ApplyOptions {
    pub concurrency: usize,
    pub wait: bool,
    pub poll_interval: Duration,
    pub timeout: Duration,
}

impl Default for ApplyOptions {
    fn default() -> Self {
        Self {
            concurrency: 4,
            wait: true,
            poll_interval: Duration::from_secs(5),
            timeout: Duration::from_secs(1800),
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
