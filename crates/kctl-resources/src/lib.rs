//! kctl-resources: ResourceAdapter contract, mutation planning and GCP adapters.
//!
//! Milestone 0 ships the shared contract + planning types; concrete adapters
//! (CAI, Cloud Run, Cloud SQL, Redis, AlloyDB) land in Milestones 1-3.
//! See docs/plan/03-resource-adapters.md.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod adapter;
pub mod cai;
pub mod cloudrun;
pub mod explain;
pub mod investigate;
pub mod maintenance;
pub mod observability;
pub mod plan;
pub mod pulse;

pub use adapter::{DiscoveryBatch, DiscoveryEvent, ResourceAdapter, ResourceSummary};
pub use cai::{CaiAdapter, CaiAsset, CaiFilter, rewrite_project_in_name};
pub use cloudrun::{CloudRunAdapter, NatSummary, RunFilter, RunKind, RunMutation, RunResource};
pub use explain::{Finding, Severity, explain, facts_from_cai, facts_from_ma, facts_from_run};
pub use maintenance::{
    MaEndpoints, MaFilter, MaMutation, MaResource, MaintenanceAdapter, RescheduleKind, ServiceKind,
};
pub use plan::{
    ApplyOptions, BatchMutationReport, ChangeDisposition, FieldDiff, PlannedChange, ResourceId,
};
