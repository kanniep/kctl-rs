//! Dry-run mutation planning types (re-exported from `kctl-cloud::plan` so all
//! clouds share one mutation-plan contract without breaking GCP callers).

pub use kctl_cloud::plan::{
    ApplyOptions, BatchMutationReport, ChangeDisposition, FieldDiff, PlannedChange, ResourceId,
    TimingStats,
};
