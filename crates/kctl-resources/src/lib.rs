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
pub mod iam;
pub mod investigate;
pub mod maintenance;
pub mod observability;
pub mod plan;
pub mod pulse;
pub mod secrets;
pub mod storage;

pub use adapter::{DiscoveryBatch, DiscoveryEvent, ResourceAdapter, ResourceSummary};
pub use cai::{CaiAdapter, CaiAsset, CaiFilter, rewrite_project_in_name};
pub use cloudrun::{CloudRunAdapter, NatSummary, RunFilter, RunKind, RunMutation, RunResource};
pub use explain::{
    Finding, Severity, explain, explain_iam_bindings, explain_principal_dossier, facts_from_cai,
    facts_from_ma, facts_from_run,
};
pub use iam::{
    IamAdapter, IamBindingRecord, IamCondition, IamEndpoints, IamFilter, IamMutationPlan,
    IamPolicyMutation, IamRoleMutation, IamRoleMutationPlan, IamRoleRecord, IamScopeTarget,
    IamTargetSpec, PrincipalAccessDossier, PrincipalKind, PrincipalSummary, RiskLevel, RoleDiff,
    RoleParent, TargetExpansionMode, build_principal_summaries, compute_role_diff, mutate_policy,
    mutate_policy_changed, resolve_iam_targets,
};
pub use maintenance::{
    MaEndpoints, MaFilter, MaMutation, MaResource, MaintenanceAdapter, RescheduleKind, ServiceKind,
};
pub use plan::{
    ApplyOptions, BatchMutationReport, ChangeDisposition, FieldDiff, PlannedChange, ResourceId,
};
pub use secrets::{
    SecretAdapter, SecretAuditConfig, SecretDiscoveryBatch, SecretFilter, SecretHygieneFinding,
    SecretHygieneKind, SecretHygieneSeverity, SecretInventoryItem, SecretMutation,
    SecretMutationPlan, audit_secret_hygiene, explain_secret, payload_fingerprint,
};
pub use storage::{
    DiscoveredBucket, GcsStorageAdapter, StorageFilter, StorageMutation, StorageMutationPlan,
    explain_bucket,
};
