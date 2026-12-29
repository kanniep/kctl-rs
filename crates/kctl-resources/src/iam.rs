//! Multi-scope IAM domain model, discovery, access graph, and safe mutation planning.
//!
//! Pure domain logic is separated from HTTP calls through [`IamEndpoints`] so
//! every adapter method can be exercised against wiremock. All mutations are
//! planned first (`Vec<PlannedChange>`) and applied only when not dry-run.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use futures::StreamExt;
use futures::future::join_all;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{Semaphore, mpsc};

use kctl_core::config::default_mode_map;
use kctl_core::scope::{CaiScope, NodeKind, ScopeSpec, ScopeTree};
use kctl_gcp::cai::{CaiIamSearchOpts, IamPolicySearchResult, search_iam_policies_stream_at};
use kctl_gcp::iam::{
    IamBinding, IamPolicy, IamRole, RoleView, ServiceAccount, ServiceAccountKey,
    TestablePermission, create_custom_role_at, delete_custom_role_at, get_iam_policy_at,
    get_role_at, list_roles_at, list_service_account_keys_at, list_service_accounts_at,
    query_testable_permissions_at, undelete_custom_role_at, update_custom_role_with_retry_at,
    update_iam_policy_with_retry_at,
};
pub use kctl_gcp::iam::{IamCondition, IamScopeTarget, RoleParent};
use kctl_gcp::{GcpApiError, GcpClient, ScopeResolver};

use crate::adapter::DiscoveryEvent;
use crate::explain::{Finding, explain_principal_dossier};
use crate::plan::{
    ApplyOptions, BatchMutationReport, ChangeDisposition, FieldDiff, PlannedChange, ResourceId,
    TimingStats,
};

const DISCOVERY_CONCURRENCY: usize = 10;

// ---------------------------------------------------------------------------
// 2A. Domain models & hierarchy graph
// ---------------------------------------------------------------------------

/// Kind of IAM principal parsed from the member prefix.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    User,
    Group,
    ServiceAccount,
    Domain,
    AllUsers,
    AllAuthenticatedUsers,
    WorkloadIdentityPool,
    Other(String),
}

impl PrincipalKind {
    /// Parse a GCP IAM member string into a principal kind.
    pub fn parse(member: &str) -> Self {
        let m = member.trim();
        if m == "allUsers" {
            return Self::AllUsers;
        }
        if m == "allAuthenticatedUsers" {
            return Self::AllAuthenticatedUsers;
        }
        if m.starts_with("user:") {
            return Self::User;
        }
        if m.starts_with("group:") {
            return Self::Group;
        }
        if m.starts_with("serviceAccount:") {
            return Self::ServiceAccount;
        }
        if m.starts_with("domain:") {
            return Self::Domain;
        }
        if m.starts_with("principal://") || m.starts_with("principalSet://") {
            return Self::WorkloadIdentityPool;
        }
        Self::Other(m.to_string())
    }

    /// True for orphaned `deleted:*` members.
    pub fn is_deleted(&self) -> bool {
        match self {
            Self::Other(s) => s.starts_with("deleted:"),
            _ => false,
        }
    }

    /// True for `allUsers` / `allAuthenticatedUsers`.
    pub fn is_public(&self) -> bool {
        matches!(self, Self::AllUsers | Self::AllAuthenticatedUsers)
    }
}

/// Where a binding was observed: directly on its scope or inherited from an ancestor.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BindingOrigin {
    Direct,
    Inherited { from: IamScopeTarget },
}

/// Flattened binding row suitable for CLI/TUI/AI tables & JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IamBindingRecord {
    pub scope: IamScopeTarget,
    pub resource_name: String,
    pub asset_type: Option<String>,
    pub project: Option<String>,
    pub folders: Vec<String>,
    pub organization: Option<String>,
    pub role: String,
    pub member: String,
    pub principal_kind: PrincipalKind,
    pub condition: Option<IamCondition>,
    pub origin: BindingOrigin,
    pub is_primitive_role: bool,
    pub is_public: bool,
    pub is_deleted_principal: bool,
    pub is_conditional: bool,
}

impl IamBindingRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        scope: IamScopeTarget,
        resource_name: impl Into<String>,
        asset_type: Option<String>,
        project: Option<String>,
        folders: Vec<String>,
        organization: Option<String>,
        role: impl Into<String>,
        member: impl Into<String>,
        condition: Option<IamCondition>,
        origin: BindingOrigin,
    ) -> Self {
        let role = role.into();
        let member = member.into();
        let principal_kind = PrincipalKind::parse(&member);
        let is_primitive_role = matches!(
            role.as_str(),
            "roles/owner" | "roles/editor" | "roles/viewer"
        );
        let is_public = matches!(
            principal_kind,
            PrincipalKind::AllUsers | PrincipalKind::AllAuthenticatedUsers
        );
        let is_deleted_principal = member.starts_with("deleted:") || principal_kind.is_deleted();
        let is_conditional = condition.is_some();
        Self {
            scope,
            resource_name: resource_name.into(),
            asset_type,
            project,
            folders,
            organization,
            role,
            member,
            principal_kind,
            condition,
            origin,
            is_primitive_role,
            is_public,
            is_deleted_principal,
            is_conditional,
        }
    }
}

/// Risk tier used for summaries and findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

/// Aggregated per-principal view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalSummary {
    pub member: String,
    pub kind: PrincipalKind,
    pub is_deleted: bool,
    pub roles: Vec<String>,
    pub direct_scopes: Vec<IamScopeTarget>,
    pub effective_projects: Vec<String>,
    pub conditional_bindings: usize,
    pub highest_risk: RiskLevel,
    pub risk_flags: Vec<String>,
}

/// One node of the org -> folder -> project access hierarchy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessHierarchyNode {
    pub scope: IamScopeTarget,
    pub display: String,
    pub parent: Option<IamScopeTarget>,
    pub direct_bindings: Vec<IamBindingRecord>,
    pub inherited_bindings: Vec<IamBindingRecord>,
    pub roles: Vec<String>,
    pub lines: Vec<String>,
    pub children: Vec<AccessHierarchyNode>,
}

/// One permission entry in a principal's effective permissions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectivePermissionEntry {
    pub permission: String,
    pub roles: Vec<String>,
    pub scopes: Vec<IamScopeTarget>,
}

/// Service account summary attached to a dossier.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceAccountSummary {
    pub name: String,
    pub email: String,
    pub project_id: String,
    pub display_name: String,
    pub description: String,
    pub disabled: bool,
    pub keys: Vec<ServiceAccountKey>,
    pub user_managed_keys: Vec<ServiceAccountKey>,
    pub oldest_key_age_days: Option<u64>,
    pub oldest_user_managed_key_age_days: Option<u64>,
}

/// Complete principal access dossier.
#[derive(Debug, Clone, Serialize)]
pub struct PrincipalAccessDossier {
    pub member: String,
    pub kind: PrincipalKind,
    pub direct_bindings: Vec<IamBindingRecord>,
    pub inherited_bindings: Vec<IamBindingRecord>,
    pub hierarchy_nodes: Vec<AccessHierarchyNode>,
    pub effective_permissions: Vec<EffectivePermissionEntry>,
    pub service_account_info: Option<ServiceAccountSummary>,
    pub findings: Vec<Finding>,
}

/// Role row for the Roles tab / CLI roles commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IamRoleRecord {
    pub name: String,
    pub short_id: String,
    pub parent: RoleParent,
    pub title: String,
    pub description: String,
    pub stage: String,
    pub included_permissions: Vec<String>,
    pub deleted: bool,
    pub etag: Option<String>,
    pub bound_principal_count: usize,
    pub is_custom: bool,
}

/// Diff between two role definitions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleDiff {
    pub left: String,
    pub right: String,
    pub added_permissions: Vec<String>,
    pub removed_permissions: Vec<String>,
    pub common_count: usize,
}

// ---------------------------------------------------------------------------
// 2B. Heterogeneous multi-scope target resolution
// ---------------------------------------------------------------------------

/// How scope inputs expand into IAM policy targets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetExpansionMode {
    /// Operate on the explicitly specified org/folder/project targets.
    #[default]
    Direct,
    /// Recursively resolve org/folders into leaf project targets.
    ExpandProjects,
}

/// IAM target input: either a ScopeSpec + mode or explicit targets.
#[derive(Debug, Clone)]
pub enum IamTargetSpec {
    Scope {
        spec: ScopeSpec,
        mode: TargetExpansionMode,
    },
    Explicit(Vec<IamScopeTarget>),
}

fn explicit_targets_from_spec(spec: &ScopeSpec) -> Vec<IamScopeTarget> {
    let mut out = Vec::new();
    if let Some(org) = &spec.org {
        out.push(IamScopeTarget::Organization(org.clone()));
    }
    for folder in &spec.folders {
        out.push(IamScopeTarget::Folder(folder.clone()));
    }
    for project in &spec.projects {
        out.push(IamScopeTarget::Project(project.clone()));
    }
    out
}

fn sort_dedup_targets(mut targets: Vec<IamScopeTarget>) -> Vec<IamScopeTarget> {
    targets.sort();
    targets.dedup();
    targets
}

fn emit_event(tx: Option<&mpsc::Sender<DiscoveryEvent>>, event: DiscoveryEvent) {
    if let Some(tx) = tx {
        let _ = tx.try_send(event);
    }
}

/// Resolve a heterogeneous multi-scope spec into deduped, stably sorted IAM targets.
pub async fn resolve_iam_targets(
    resolver: &ScopeResolver<'_>,
    spec: &ScopeSpec,
    mode: TargetExpansionMode,
    tx: Option<&mpsc::Sender<DiscoveryEvent>>,
) -> Result<Vec<IamScopeTarget>, GcpApiError> {
    let needs_resolution = matches!(mode, TargetExpansionMode::ExpandProjects) || spec.accessible;
    if !needs_resolution {
        let targets = sort_dedup_targets(explicit_targets_from_spec(spec));
        emit_event(
            tx,
            DiscoveryEvent::ScopeResolved {
                projects: targets
                    .iter()
                    .filter(|t| matches!(t, IamScopeTarget::Project(_)))
                    .count(),
                warnings: 0,
            },
        );
        return Ok(targets);
    }

    let mut resolve_spec = spec.clone();
    if matches!(mode, TargetExpansionMode::ExpandProjects) {
        resolve_spec.recursive = true;
    }
    let tree = resolver.resolve(&resolve_spec, &default_mode_map()).await?;
    for warning in &tree.warnings {
        emit_event(
            tx,
            DiscoveryEvent::Warning {
                scope: warning.scope.clone(),
                message: warning.message.clone(),
            },
        );
    }
    let targets: Vec<IamScopeTarget> = if matches!(mode, TargetExpansionMode::ExpandProjects) {
        tree.projects
            .iter()
            .map(|p| IamScopeTarget::Project(p.project_id.clone()))
            .collect()
    } else {
        let mut out: Vec<IamScopeTarget> = tree
            .projects
            .iter()
            .map(|p| IamScopeTarget::Project(p.project_id.clone()))
            .collect();
        if out.is_empty() {
            out = explicit_targets_from_spec(spec);
        }
        out
    };
    let targets = sort_dedup_targets(targets);
    emit_event(
        tx,
        DiscoveryEvent::ScopeResolved {
            projects: targets
                .iter()
                .filter(|t| matches!(t, IamScopeTarget::Project(_)))
                .count(),
            warnings: tree.warnings.len(),
        },
    );
    Ok(targets)
}

// ---------------------------------------------------------------------------
// 2C. IamAdapter
// ---------------------------------------------------------------------------

/// Endpoint overrides for IamAdapter (tests / emulators).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IamEndpoints {
    pub cai: String,
    pub crm_v3: String,
    pub iam: String,
}

impl Default for IamEndpoints {
    fn default() -> Self {
        Self {
            cai: kctl_gcp::cai::cai_base(),
            crm_v3: kctl_gcp::iam::crm_v3_base(),
            iam: kctl_gcp::iam::iam_base(),
        }
    }
}

/// Filters applied to discovered IAM bindings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IamFilter {
    pub principal: Option<String>,
    pub role: Option<String>,
    pub permission: Option<String>,
    pub only_primitive: bool,
    pub only_public: bool,
    pub only_conditional: bool,
    pub only_deleted: bool,
    pub exclude_google_managed: bool,
}

fn permission_matches_role(role: &str, permission: &str) -> bool {
    if role == permission || role == "roles/owner" {
        return true;
    }
    if role == "roles/editor" {
        return !(permission.starts_with("iam.") || permission.starts_with("resourcemanager."));
    }
    if role == "roles/viewer" {
        return permission.ends_with(".get")
            || permission.ends_with(".list")
            || permission.ends_with(".getIamPolicy");
    }
    let service = role
        .strip_prefix("roles/")
        .and_then(|rest| rest.split('.').next())
        .unwrap_or("");
    if !service.is_empty() && permission.starts_with(service) {
        return true;
    }
    role.contains("Admin") || role.contains("admin")
}

fn binding_matches_filter(record: &IamBindingRecord, filter: &IamFilter) -> bool {
    if let Some(p) = filter
        .principal
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let low = record.member.to_lowercase();
        let needle = p.to_lowercase();
        if !low.contains(&needle) && !low.ends_with(&needle) {
            return false;
        }
    }
    if let Some(role) = filter
        .role
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && record.role != role
    {
        return false;
    }
    if let Some(perm) = filter
        .permission
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !permission_matches_role(&record.role, perm)
    {
        return false;
    }
    if filter.only_primitive && !record.is_primitive_role {
        return false;
    }
    if filter.only_public && !record.is_public {
        return false;
    }
    if filter.only_conditional && !record.is_conditional {
        return false;
    }
    if filter.only_deleted && !record.is_deleted_principal {
        return false;
    }
    if filter.exclude_google_managed && record.role.starts_with("roles/") {
        return false;
    }
    true
}

fn filter_bindings(bindings: &[IamBindingRecord], filter: &IamFilter) -> Vec<IamBindingRecord> {
    let mut out: Vec<IamBindingRecord> = bindings
        .iter()
        .filter(|b| binding_matches_filter(b, filter))
        .cloned()
        .collect();
    out.sort_by(|a, b| {
        a.scope
            .cmp(&b.scope)
            .then_with(|| a.role.cmp(&b.role))
            .then_with(|| a.member.cmp(&b.member))
            .then_with(|| condition_sort_key(&a.condition).cmp(&condition_sort_key(&b.condition)))
    });
    out.dedup_by(|a, b| {
        a.scope == b.scope && a.role == b.role && a.member == b.member && a.condition == b.condition
    });
    out
}

fn condition_sort_key(condition: &Option<IamCondition>) -> (String, String) {
    condition
        .as_ref()
        .map(|c| (c.title.clone(), c.expression.clone()))
        .unwrap_or_default()
}

fn scope_from_search_result(result: &IamPolicySearchResult) -> Option<IamScopeTarget> {
    if let Some(org) = result.organization.as_deref().filter(|s| !s.is_empty())
        && let Some(t) = IamScopeTarget::parse(org)
    {
        return Some(t);
    }
    if let Some(folder) = result.folders.iter().find(|s| !s.is_empty())
        && let Some(t) = IamScopeTarget::parse(folder)
    {
        return Some(t);
    }
    if let Some(project) = result.project.as_deref().filter(|s| !s.is_empty())
        && let Some(t) = IamScopeTarget::parse(project)
    {
        return Some(t);
    }
    if !result.resource.is_empty() {
        return IamScopeTarget::parse(&result.resource);
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn record_from_binding(
    scope: &IamScopeTarget,
    resource_name: &str,
    asset_type: Option<String>,
    project: Option<String>,
    folders: Vec<String>,
    organization: Option<String>,
    binding: &IamBinding,
    member: &str,
) -> IamBindingRecord {
    let mut project = project;
    let mut folders = folders;
    let mut organization = organization;
    match scope {
        IamScopeTarget::Organization(id) => {
            if organization.is_none() {
                organization = Some(format!("organizations/{id}"));
            }
        }
        IamScopeTarget::Folder(id) => {
            if folders.is_empty() {
                folders = vec![format!("folders/{id}")];
            }
        }
        IamScopeTarget::Project(id) => {
            if project.is_none() {
                project = Some(format!("projects/{id}"));
            }
        }
    }
    IamBindingRecord::new(
        scope.clone(),
        resource_name,
        asset_type,
        project,
        folders,
        organization,
        binding.role.clone(),
        member.to_string(),
        binding.condition.clone(),
        BindingOrigin::Direct,
    )
}

fn policy_bindings_for_scope(
    scope: &IamScopeTarget,
    resource_name: &str,
    asset_type: Option<String>,
    project: Option<String>,
    folders: Vec<String>,
    organization: Option<String>,
    policy: &IamPolicy,
) -> Vec<IamBindingRecord> {
    let mut out = Vec::new();
    for binding in &policy.bindings {
        for member in &binding.members {
            out.push(record_from_binding(
                scope,
                resource_name,
                asset_type.clone(),
                project.clone(),
                folders.clone(),
                organization.clone(),
                binding,
                member,
            ));
        }
    }
    out
}

fn project_from_scope(scope: &IamScopeTarget) -> Option<String> {
    match scope {
        IamScopeTarget::Project(id) => Some(id.clone()),
        _ => None,
    }
}

fn binding_project_id(record: &IamBindingRecord) -> Option<String> {
    if let Some(id) = project_from_scope(&record.scope) {
        return Some(id);
    }
    record
        .project
        .as_deref()
        .map(|p| p.strip_prefix("projects/").unwrap_or(p).to_string())
}

/// Compute deterministic per-principal summaries from flattened bindings.
pub fn build_principal_summaries(bindings: &[IamBindingRecord]) -> Vec<PrincipalSummary> {
    let mut by_member: BTreeMap<String, Vec<&IamBindingRecord>> = BTreeMap::new();
    for binding in bindings {
        by_member
            .entry(binding.member.clone())
            .or_default()
            .push(binding);
    }
    let mut out = Vec::new();
    for (member, rows) in by_member {
        let kind = PrincipalKind::parse(&member);
        let mut roles: BTreeSet<String> = BTreeSet::new();
        let mut scopes: BTreeSet<IamScopeTarget> = BTreeSet::new();
        let mut projects: BTreeSet<String> = BTreeSet::new();
        let mut flags: BTreeSet<String> = BTreeSet::new();
        let mut conditional_bindings = 0usize;
        let mut highest_risk = RiskLevel::Low;
        let mut is_deleted = member.starts_with("deleted:") || kind.is_deleted();

        for row in &rows {
            roles.insert(row.role.clone());
            if row.origin == BindingOrigin::Direct {
                scopes.insert(row.scope.clone());
            }
            if let Some(project) = binding_project_id(row) {
                projects.insert(project);
            }
            if row.is_conditional {
                conditional_bindings += 1;
            }
            if row.is_public {
                flags.insert("public-access".into());
                highest_risk = highest_risk.max(RiskLevel::Critical);
            }
            if row.is_deleted_principal {
                is_deleted = true;
                flags.insert("deleted-principal".into());
                highest_risk = highest_risk.max(RiskLevel::Medium);
            }
            if row.role == "roles/owner" {
                flags.insert("primitive-owner".into());
                if matches!(
                    row.scope,
                    IamScopeTarget::Organization(_) | IamScopeTarget::Folder(_)
                ) || is_prod_like(row)
                {
                    highest_risk = highest_risk.max(RiskLevel::High);
                } else {
                    highest_risk = highest_risk.max(RiskLevel::Medium);
                }
            }
            if row.role == "roles/editor" {
                flags.insert("primitive-editor".into());
                if matches!(
                    row.scope,
                    IamScopeTarget::Organization(_) | IamScopeTarget::Folder(_)
                ) || is_prod_like(row)
                {
                    highest_risk = highest_risk.max(RiskLevel::High);
                } else {
                    highest_risk = highest_risk.max(RiskLevel::Medium);
                }
            }
            if row.role == "roles/viewer" {
                flags.insert("primitive-viewer".into());
                highest_risk = highest_risk.max(RiskLevel::Low);
            }
            if matches!(row.scope, IamScopeTarget::Organization(_)) && is_admin_role(&row.role) {
                flags.insert("org-wide-admin".into());
                highest_risk = highest_risk.max(RiskLevel::High);
            }
            if is_admin_role(&row.role) && row.condition.is_none() {
                flags.insert("unconditional-admin".into());
                highest_risk = highest_risk.max(RiskLevel::Medium);
            }
        }
        out.push(PrincipalSummary {
            member,
            kind,
            is_deleted,
            roles: roles.into_iter().collect(),
            direct_scopes: scopes.into_iter().collect(),
            effective_projects: projects.into_iter().collect(),
            conditional_bindings,
            highest_risk,
            risk_flags: flags.into_iter().collect(),
        });
    }
    out.sort_by(|a, b| {
        b.highest_risk
            .cmp(&a.highest_risk)
            .then_with(|| a.member.cmp(&b.member))
    });
    out
}

fn is_admin_role(role: &str) -> bool {
    role == "roles/owner"
        || role == "roles/editor"
        || role.contains("admin")
        || role.contains("Admin")
        || role.ends_with(".owner")
}

fn is_prod_like(binding: &IamBindingRecord) -> bool {
    let scope_id = binding.scope.id().to_lowercase();
    let project = binding.project.as_deref().unwrap_or("").to_lowercase();
    scope_id.contains("prod") || project.contains("prod")
}

/// Pure role definition diff.
pub fn compute_role_diff(left: &IamRole, right: &IamRole) -> RoleDiff {
    let left_set: BTreeSet<&String> = left.included_permissions.iter().collect();
    let right_set: BTreeSet<&String> = right.included_permissions.iter().collect();
    let added_permissions = right_set
        .difference(&left_set)
        .map(|s| (*s).clone())
        .collect();
    let removed_permissions = left_set
        .difference(&right_set)
        .map(|s| (*s).clone())
        .collect();
    let common_count = left_set.intersection(&right_set).count();
    RoleDiff {
        left: left.name.clone(),
        right: right.name.clone(),
        added_permissions,
        removed_permissions,
        common_count,
    }
}

/// Multi-scope IAM discovery, auditing, planning, and apply adapter.
pub struct IamAdapter {
    client: Arc<GcpClient>,
    endpoints: IamEndpoints,
}

impl IamAdapter {
    pub fn new(client: Arc<GcpClient>, endpoints: IamEndpoints) -> Self {
        Self { client, endpoints }
    }

    pub fn with_default_endpoints(client: Arc<GcpClient>) -> Self {
        Self::new(client, IamEndpoints::default())
    }

    pub fn endpoints(&self) -> &IamEndpoints {
        &self.endpoints
    }

    /// Discover IAM bindings for a multi-scope spec (CAI fast path + CRM fallback).
    pub async fn discover_bindings(
        &self,
        scope: &ScopeSpec,
        filter: &IamFilter,
        tx: Option<&mpsc::Sender<DiscoveryEvent>>,
    ) -> Result<Vec<IamBindingRecord>, GcpApiError> {
        let mut records: Vec<IamBindingRecord> = Vec::new();
        let mut fallback = scope.accessible
            || (scope.org.is_none() && scope.folders.is_empty() && !scope.projects.is_empty());

        let cai_roots: Vec<CaiScope> = if scope.accessible {
            Vec::new()
        } else if let Some(org) = &scope.org {
            vec![CaiScope::Organization(org.clone())]
        } else {
            scope
                .folders
                .iter()
                .map(|f| CaiScope::Folder(f.clone()))
                .collect()
        };

        if !cai_roots.is_empty() {
            emit_event(
                tx,
                DiscoveryEvent::CaiPreFilter {
                    asset_types: vec!["cloudresourcemanager.googleapis.com/Project".into()],
                    matched_projects: cai_roots.len(),
                },
            );
            let mut query_parts: Vec<String> = Vec::new();
            if let Some(p) = filter
                .principal
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                query_parts.push(format!("policy:{p}"));
            }
            if let Some(r) = filter
                .role
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                query_parts.push(format!("policy:{r}"));
            }
            if let Some(p) = filter
                .permission
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                query_parts.push(format!("permission:{p}"));
            }
            let opts = CaiIamSearchOpts {
                query: if query_parts.is_empty() {
                    None
                } else {
                    Some(query_parts.join(" "))
                },
                asset_types: Vec::new(),
                order_by: None,
                page_size: None,
            };
            for cai_scope in &cai_roots {
                let path = cai_scope.as_path();
                if self.client.is_cai_denied(&path) {
                    fallback = true;
                    continue;
                }
                let stream = search_iam_policies_stream_at(
                    self.client.as_ref(),
                    &self.endpoints.cai,
                    cai_scope,
                    &opts,
                );
                let mut stream = std::pin::pin!(stream);
                let mut failed = false;
                while let Some(page) = stream.next().await {
                    match page {
                        Ok(results) => {
                            let mut page_count = 0usize;
                            for result in results {
                                let Some(target_scope) = scope_from_search_result(&result) else {
                                    continue;
                                };
                                let resource_name = if result.resource.is_empty() {
                                    target_scope.full_resource_name()
                                } else {
                                    result.resource.clone()
                                };
                                let rows = policy_bindings_for_scope(
                                    &target_scope,
                                    &resource_name,
                                    result.asset_type.clone(),
                                    result.project.clone(),
                                    result.folders.clone(),
                                    result.organization.clone(),
                                    &result.policy,
                                );
                                page_count += rows.len();
                                records.extend(rows);
                            }
                            emit_event(
                                tx,
                                DiscoveryEvent::Chunk {
                                    project: path.clone(),
                                    items: page_count,
                                },
                            );
                        }
                        Err(err) => {
                            if err.status == 403
                                || err.status == 404
                                || err.is_api_disabled()
                                || err.is_permission_denied()
                            {
                                self.client.mark_cai_denied(&path);
                                emit_event(
                                    tx,
                                    DiscoveryEvent::Warning {
                                        scope: path.clone(),
                                        message: format!(
                                            "CAI unavailable, falling back to CRM: {err}"
                                        ),
                                    },
                                );
                                fallback = true;
                                failed = true;
                                break;
                            }
                            return Err(err);
                        }
                    }
                }
                let _ = failed;
            }
        }

        if fallback {
            let mut resolve_spec = scope.clone();
            resolve_spec.recursive = true;
            let resolver = ScopeResolver::new(self.client.as_ref())
                .with_crm_base(self.endpoints.crm_v3.clone());
            let tree = resolver.resolve(&resolve_spec, &default_mode_map()).await?;
            for warning in &tree.warnings {
                emit_event(
                    tx,
                    DiscoveryEvent::Warning {
                        scope: warning.scope.clone(),
                        message: warning.message.clone(),
                    },
                );
            }
            let mut targets: Vec<IamScopeTarget> = tree
                .projects
                .iter()
                .map(|p| IamScopeTarget::Project(p.project_id.clone()))
                .collect();
            if targets.is_empty() {
                targets = explicit_targets_from_spec(scope);
            }
            let targets = sort_dedup_targets(targets);
            let sem = Arc::new(Semaphore::new(DISCOVERY_CONCURRENCY));
            let futures = targets.into_iter().map(|target| {
                let sem = sem.clone();
                async move {
                    let _permit = sem.acquire_owned().await.ok();
                    let result =
                        get_iam_policy_at(self.client.as_ref(), &self.endpoints.crm_v3, &target)
                            .await;
                    (target, result)
                }
            });
            let results = join_all(futures).await;
            for (target, result) in results {
                match result {
                    Ok(policy) => {
                        let rows = policy_bindings_for_scope(
                            &target,
                            &target.full_resource_name(),
                            None,
                            None,
                            Vec::new(),
                            None,
                            &policy,
                        );
                        emit_event(
                            tx,
                            DiscoveryEvent::Chunk {
                                project: target.resource_path(),
                                items: rows.len(),
                            },
                        );
                        records.extend(rows);
                    }
                    Err(err)
                        if err.status == 403
                            || err.status == 404
                            || err.is_api_disabled()
                            || err.is_permission_denied() =>
                    {
                        emit_event(
                            tx,
                            DiscoveryEvent::Warning {
                                scope: target.resource_path(),
                                message: err.to_string(),
                            },
                        );
                    }
                    Err(err) => return Err(err),
                }
            }
        }

        let filtered = filter_bindings(&records, filter);
        emit_event(
            tx,
            DiscoveryEvent::Done {
                total: filtered.len(),
            },
        );
        Ok(filtered)
    }

    /// Build the full principal dossier (direct vs inherited access, permissions, SA info, findings).
    pub async fn build_principal_dossier(
        &self,
        member: &str,
        scope: &ScopeSpec,
        bindings: &[IamBindingRecord],
        expand_permissions: bool,
        include_sa_keys: bool,
    ) -> Result<PrincipalAccessDossier, GcpApiError> {
        let kind = PrincipalKind::parse(member);
        let member_bindings: Vec<IamBindingRecord> = bindings
            .iter()
            .filter(|b| b.member == member)
            .cloned()
            .collect();
        let mut direct_bindings: Vec<IamBindingRecord> = member_bindings
            .iter()
            .filter(|b| b.origin == BindingOrigin::Direct)
            .cloned()
            .collect();
        direct_bindings.sort_by(record_order);
        direct_bindings.dedup();

        // Best-effort scope tree for ancestry; binding metadata remains the fallback.
        let mut resolve_spec = scope.clone();
        resolve_spec.recursive = true;
        let tree = ScopeResolver::new(self.client.as_ref())
            .with_crm_base(self.endpoints.crm_v3.clone())
            .resolve(&resolve_spec, &default_mode_map())
            .await
            .unwrap_or_default();
        let parent_map = build_parent_map(&tree);

        let mut scopes: BTreeSet<IamScopeTarget> = BTreeSet::new();
        for b in &direct_bindings {
            scopes.insert(b.scope.clone());
        }
        for p in &tree.projects {
            scopes.insert(IamScopeTarget::Project(p.project_id.clone()));
        }
        for t in explicit_targets_from_spec(scope) {
            if matches!(t, IamScopeTarget::Project(_)) {
                scopes.insert(t);
            }
        }
        for s in scopes.clone() {
            if let Some(parent) = parent_map.get(&s) {
                scopes.insert(parent.clone());
            }
        }

        let mut node_map: BTreeMap<IamScopeTarget, AccessHierarchyNode> = BTreeMap::new();
        for s in &scopes {
            let node_direct: Vec<IamBindingRecord> = direct_bindings
                .iter()
                .filter(|b| &b.scope == s)
                .cloned()
                .collect();
            let mut node_inherited: Vec<IamBindingRecord> = Vec::new();
            for source in &direct_bindings {
                if &source.scope == s {
                    continue;
                }
                if is_ancestor_scope(&source.scope, s, &parent_map, scope, &direct_bindings) {
                    let mut inherited = source.clone();
                    inherited.scope = s.clone();
                    inherited.resource_name = s.full_resource_name();
                    inherited.origin = BindingOrigin::Inherited {
                        from: source.scope.clone(),
                    };
                    node_inherited.push(inherited);
                }
            }
            node_inherited.sort_by(record_order);
            node_inherited.dedup();
            let mut roles: BTreeSet<String> = BTreeSet::new();
            let mut lines: Vec<String> = Vec::new();
            for b in &node_direct {
                roles.insert(b.role.clone());
                lines.push(format!(
                    "[DIRECT] {}{}",
                    b.role,
                    condition_suffix(&b.condition)
                ));
            }
            for b in &node_inherited {
                roles.insert(b.role.clone());
                let from = match &b.origin {
                    BindingOrigin::Inherited { from } => from.resource_path(),
                    BindingOrigin::Direct => String::new(),
                };
                lines.push(format!(
                    "[INHERITED] {}{} (from {})",
                    b.role,
                    condition_suffix(&b.condition),
                    from
                ));
            }
            lines.sort();
            lines.dedup();
            node_map.insert(
                s.clone(),
                AccessHierarchyNode {
                    scope: s.clone(),
                    display: s.display(),
                    parent: parent_map.get(s).cloned(),
                    direct_bindings: node_direct,
                    inherited_bindings: node_inherited,
                    roles: roles.into_iter().collect(),
                    lines,
                    children: Vec::new(),
                },
            );
        }

        // Nest nodes into a tree using the parent map.
        let mut roots: Vec<AccessHierarchyNode> = Vec::new();
        let mut children_map: BTreeMap<IamScopeTarget, Vec<IamScopeTarget>> = BTreeMap::new();
        for s in node_map.keys() {
            if let Some(parent) = parent_map.get(s)
                && node_map.contains_key(parent)
            {
                children_map
                    .entry(parent.clone())
                    .or_default()
                    .push(s.clone());
            } else {
                roots.push(node_map.get(s).cloned().unwrap());
            }
        }
        fn attach_children(
            node: &mut AccessHierarchyNode,
            node_map: &BTreeMap<IamScopeTarget, AccessHierarchyNode>,
            children_map: &BTreeMap<IamScopeTarget, Vec<IamScopeTarget>>,
        ) {
            if let Some(children) = children_map.get(&node.scope) {
                let mut kids: Vec<AccessHierarchyNode> = children
                    .iter()
                    .filter_map(|s| node_map.get(s).cloned())
                    .collect();
                for kid in &mut kids {
                    attach_children(kid, node_map, children_map);
                }
                node.children = kids;
            }
        }
        for root in &mut roots {
            attach_children(root, &node_map, &children_map);
        }
        roots.sort_by(|a, b| a.scope.cmp(&b.scope));

        let mut inherited_bindings: Vec<IamBindingRecord> = node_map
            .values()
            .flat_map(|n| n.inherited_bindings.iter().cloned())
            .collect();
        inherited_bindings.sort_by(record_order);
        inherited_bindings.dedup();

        let effective_permissions = if expand_permissions {
            self.effective_permissions(&direct_bindings, &inherited_bindings)
                .await
        } else {
            Vec::new()
        };

        let service_account_info = if matches!(kind, PrincipalKind::ServiceAccount) {
            self.service_account_summary(member, scope, &direct_bindings, include_sa_keys)
                .await
        } else {
            None
        };

        let mut dossier = PrincipalAccessDossier {
            member: member.to_string(),
            kind,
            direct_bindings,
            inherited_bindings,
            hierarchy_nodes: roots,
            effective_permissions,
            service_account_info,
            findings: Vec::new(),
        };
        dossier.findings = explain_principal_dossier(&dossier);
        Ok(dossier)
    }

    async fn effective_permissions(
        &self,
        direct: &[IamBindingRecord],
        inherited: &[IamBindingRecord],
    ) -> Vec<EffectivePermissionEntry> {
        let all: Vec<&IamBindingRecord> = direct.iter().chain(inherited.iter()).collect();
        let roles: BTreeSet<String> = all.iter().map(|b| b.role.clone()).collect();
        let sem = Arc::new(Semaphore::new(DISCOVERY_CONCURRENCY));
        let futures = roles.iter().cloned().map(|role| {
            let sem = sem.clone();
            async move {
                let _permit = sem.acquire_owned().await.ok();
                let result = get_role_at(self.client.as_ref(), &self.endpoints.iam, &role).await;
                (role, result)
            }
        });
        let fetched = join_all(futures).await;
        let mut defs: HashMap<String, Vec<String>> = HashMap::new();
        for (role, result) in fetched {
            if let Ok(role_def) = result {
                defs.insert(role, role_def.included_permissions);
            }
        }
        let mut map: BTreeMap<String, (BTreeSet<String>, BTreeSet<IamScopeTarget>)> =
            BTreeMap::new();
        for b in all {
            if let Some(perms) = defs.get(&b.role) {
                for perm in perms {
                    let entry = map.entry(perm.clone()).or_default();
                    entry.0.insert(b.role.clone());
                    entry.1.insert(b.scope.clone());
                }
            }
        }
        map.into_iter()
            .map(|(permission, (roles, scopes))| EffectivePermissionEntry {
                permission,
                roles: roles.into_iter().collect(),
                scopes: scopes.into_iter().collect(),
            })
            .collect()
    }

    async fn service_account_summary(
        &self,
        member: &str,
        scope: &ScopeSpec,
        bindings: &[IamBindingRecord],
        include_keys: bool,
    ) -> Option<ServiceAccountSummary> {
        let email = member.strip_prefix("serviceAccount:").unwrap_or(member);
        let project = scope
            .projects
            .first()
            .cloned()
            .or_else(|| bindings.iter().find_map(binding_project_id))
            .or_else(|| {
                email
                    .split('@')
                    .nth(1)
                    .and_then(|d| d.strip_suffix(".iam.gserviceaccount.com"))
                    .map(str::to_string)
            })?;
        let accounts =
            list_service_accounts_at(self.client.as_ref(), &self.endpoints.iam, &project)
                .await
                .ok()?;
        let account = accounts.into_iter().find(|a| a.email == email)?;
        let keys = if include_keys {
            list_service_account_keys_at(
                self.client.as_ref(),
                &self.endpoints.iam,
                &account.name,
                &[],
            )
            .await
            .unwrap_or_default()
        } else {
            Vec::new()
        };
        let now = jiff::Timestamp::now();
        let key_age = |key: &ServiceAccountKey| -> Option<u64> {
            let ts = key
                .valid_after_time
                .as_deref()
                .and_then(|s| s.parse::<jiff::Timestamp>().ok())?;
            let secs = (now - ts).as_secs();
            Some(u64::try_from(secs.max(0) / 86_400).unwrap_or(0))
        };
        let oldest_key_age_days = keys.iter().filter_map(key_age).max();
        let user_managed_keys: Vec<ServiceAccountKey> = keys
            .iter()
            .filter(|k| k.key_type.eq_ignore_ascii_case("USER_MANAGED"))
            .cloned()
            .collect();
        let oldest_user_managed_key_age_days = user_managed_keys.iter().filter_map(key_age).max();
        Some(ServiceAccountSummary {
            name: account.name,
            email: account.email,
            project_id: account.project_id,
            display_name: account.display_name,
            description: account.description,
            disabled: account.disabled,
            keys,
            user_managed_keys,
            oldest_key_age_days,
            oldest_user_managed_key_age_days,
        })
    }

    /// List roles under the given parents (bounded concurrency, partial-failure tolerant).
    pub async fn list_roles(
        &self,
        parents: &[RoleParent],
        include_predefined: bool,
        show_deleted: bool,
    ) -> Result<Vec<IamRoleRecord>, GcpApiError> {
        let mut all_parents: Vec<RoleParent> = parents.to_vec();
        if include_predefined {
            all_parents.push(RoleParent::Predefined);
        }
        all_parents.sort_by_key(|p| p.parent_path());
        all_parents.dedup();
        if all_parents.is_empty() {
            return Ok(Vec::new());
        }
        let had_parents = true;
        let sem = Arc::new(Semaphore::new(DISCOVERY_CONCURRENCY));
        let futures = all_parents.into_iter().map(|parent| {
            let sem = sem.clone();
            async move {
                let _permit = sem.acquire_owned().await.ok();
                let result = list_roles_at(
                    self.client.as_ref(),
                    &self.endpoints.iam,
                    &parent,
                    RoleView::Full,
                    show_deleted,
                )
                .await;
                (parent, result)
            }
        });
        let results = join_all(futures).await;
        let mut records = Vec::new();
        let mut last_error: Option<GcpApiError> = None;
        let mut any_success = false;
        for (parent, result) in results {
            match result {
                Ok(roles) => {
                    any_success = true;
                    for role in roles {
                        let role_parent = match &parent {
                            RoleParent::Predefined => RoleParent::Predefined,
                            _ => RoleParent::from_role_name(&role.name),
                        };
                        let is_custom = role.is_custom();
                        records.push(IamRoleRecord {
                            short_id: role.role_id().to_string(),
                            name: role.name.clone(),
                            parent: role_parent,
                            title: role.title,
                            description: role.description,
                            stage: role.stage.unwrap_or_default(),
                            included_permissions: role.included_permissions,
                            deleted: role.deleted,
                            etag: role.etag,
                            bound_principal_count: 0,
                            is_custom,
                        });
                    }
                }
                Err(err) => last_error = Some(err),
            }
        }
        if !any_success && had_parents {
            return Err(last_error.unwrap_or_else(|| GcpApiError::transport("list roles failed")));
        }
        records.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(records)
    }

    /// Fetch and diff two roles.
    pub async fn diff_roles(
        &self,
        left_role: &str,
        right_role: &str,
    ) -> Result<RoleDiff, GcpApiError> {
        let (left, right) = tokio::join!(
            get_role_at(self.client.as_ref(), &self.endpoints.iam, left_role),
            get_role_at(self.client.as_ref(), &self.endpoints.iam, right_role)
        );
        Ok(compute_role_diff(&left?, &right?))
    }

    /// List service accounts across resolved projects in scope.
    pub async fn list_service_accounts_in_scope(
        &self,
        scope: &ScopeSpec,
        include_keys: bool,
        tx: Option<&mpsc::Sender<DiscoveryEvent>>,
    ) -> Result<Vec<ServiceAccountSummary>, GcpApiError> {
        let projects: Vec<String> = if !scope.projects.is_empty()
            && scope.org.is_none()
            && scope.folders.is_empty()
            && !scope.accessible
        {
            scope.projects.clone()
        } else {
            let mut resolve_spec = scope.clone();
            resolve_spec.recursive = true;
            let tree = ScopeResolver::new(self.client.as_ref())
                .with_crm_base(self.endpoints.crm_v3.clone())
                .resolve(&resolve_spec, &default_mode_map())
                .await?;
            for warning in &tree.warnings {
                emit_event(
                    tx,
                    DiscoveryEvent::Warning {
                        scope: warning.scope.clone(),
                        message: warning.message.clone(),
                    },
                );
            }
            tree.projects.into_iter().map(|p| p.project_id).collect()
        };
        let projects = sort_dedup_strings(projects);
        let sem = Arc::new(Semaphore::new(DISCOVERY_CONCURRENCY));
        let futures = projects.into_iter().map(|project| {
            let sem = sem.clone();
            async move {
                let _permit = sem.acquire_owned().await.ok();
                let accounts =
                    list_service_accounts_at(self.client.as_ref(), &self.endpoints.iam, &project)
                        .await;
                (project, accounts)
            }
        });
        let results = join_all(futures).await;
        let mut out = Vec::new();
        for (project, accounts) in results {
            match accounts {
                Ok(accounts) => {
                    let mut rows = Vec::new();
                    for account in accounts {
                        let keys = if include_keys {
                            list_service_account_keys_at(
                                self.client.as_ref(),
                                &self.endpoints.iam,
                                &account.name,
                                &[],
                            )
                            .await
                            .unwrap_or_default()
                        } else {
                            Vec::new()
                        };
                        rows.push(service_account_summary_from(account, keys));
                    }
                    emit_event(
                        tx,
                        DiscoveryEvent::Chunk {
                            project: project.clone(),
                            items: rows.len(),
                        },
                    );
                    out.extend(rows);
                }
                Err(err)
                    if err.status == 403
                        || err.status == 404
                        || err.is_api_disabled()
                        || err.is_permission_denied() =>
                {
                    emit_event(
                        tx,
                        DiscoveryEvent::Warning {
                            scope: project,
                            message: err.to_string(),
                        },
                    );
                }
                Err(err) => return Err(err),
            }
        }
        out.sort_by(|a, b| a.email.cmp(&b.email));
        emit_event(tx, DiscoveryEvent::Done { total: out.len() });
        Ok(out)
    }

    // -----------------------------------------------------------------------
    // 2D. Policy mutation planning & apply
    // -----------------------------------------------------------------------

    pub async fn plan_policy_mutations(
        &self,
        targets: &[IamScopeTarget],
        mutation: &IamPolicyMutation,
    ) -> Result<IamMutationPlan, GcpApiError> {
        let targets = sort_dedup_targets(targets.to_vec());
        let sem = Arc::new(Semaphore::new(DISCOVERY_CONCURRENCY));
        let futures = targets.iter().cloned().map(|target| {
            let sem = sem.clone();
            async move {
                let _permit = sem.acquire_owned().await.ok();
                let result =
                    get_iam_policy_at(self.client.as_ref(), &self.endpoints.crm_v3, &target).await;
                (target, result)
            }
        });
        let fetched = join_all(futures).await;
        let mut changes = Vec::new();
        let mut warnings = Vec::new();
        let action = policy_action(mutation);
        for (target, result) in fetched {
            let resource_id = target_resource_id(&target);
            match result {
                Ok(policy) => {
                    let (_, fields) = mutate_policy(&policy, mutation);
                    let disposition = if fields.is_empty() {
                        ChangeDisposition::Unchanged
                    } else {
                        ChangeDisposition::WillChange
                    };
                    if !fields.is_empty() {
                        warnings.extend(risky_grant_warnings(&target, mutation));
                    }
                    changes.push(PlannedChange {
                        resource_id,
                        action: action.to_string(),
                        disposition,
                        fields,
                    });
                }
                Err(err)
                    if err.status == 403
                        || err.status == 404
                        || err.is_api_disabled()
                        || err.is_permission_denied() =>
                {
                    let message = err.to_string();
                    warnings.push(format!("{}: {message}", target.resource_path()));
                    changes.push(PlannedChange {
                        resource_id,
                        action: action.to_string(),
                        disposition: ChangeDisposition::NotApplicable { reason: message },
                        fields: Vec::new(),
                    });
                }
                Err(err) => return Err(err),
            }
        }
        Ok(IamMutationPlan {
            mutation: mutation.clone(),
            targets,
            changes,
            warnings,
        })
    }

    pub async fn apply_policy_mutations(
        &self,
        plan: &IamMutationPlan,
        opts: &ApplyOptions,
        tx: Option<&mpsc::Sender<DiscoveryEvent>>,
    ) -> Result<BatchMutationReport, GcpApiError> {
        let started = Instant::now();
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        counts.insert("total".into(), plan.changes.len());
        let will_change = plan
            .changes
            .iter()
            .filter(|c| c.disposition == ChangeDisposition::WillChange)
            .count();
        let unchanged = plan
            .changes
            .iter()
            .filter(|c| c.disposition == ChangeDisposition::Unchanged)
            .count();
        let not_applicable = plan
            .changes
            .iter()
            .filter(|c| matches!(c.disposition, ChangeDisposition::NotApplicable { .. }))
            .count();
        counts.insert("will_change".into(), will_change);
        counts.insert("unchanged".into(), unchanged);
        counts.insert("not_applicable".into(), not_applicable);
        counts.insert("applied".into(), 0);
        counts.insert("failed".into(), 0);
        let mut warnings = plan.warnings.clone();
        let mut results = Vec::new();

        if opts.dry_run {
            for change in &plan.changes {
                results.push(json!({
                    "resource": change.resource_id.full_name,
                    "action": change.action,
                    "disposition": change.disposition,
                    "status": "dry_run",
                }));
            }
            let report = BatchMutationReport {
                service: "iam".into(),
                dry_run: true,
                counts,
                results,
                warnings,
                timing: Some(timing_stats(started, plan.changes.len())),
            };
            emit_event(
                tx,
                DiscoveryEvent::Done {
                    total: plan.changes.len(),
                },
            );
            return Ok(report);
        }

        let sem = Arc::new(Semaphore::new(opts.concurrency.max(1)));
        let futures = plan.changes.iter().enumerate().map(|(idx, change)| {
            let sem = sem.clone();
            let target = plan.targets.get(idx).cloned();
            let mutation = plan.mutation.clone();
            async move {
                let _permit = sem.acquire_owned().await.ok();
                let target = target.unwrap_or_else(|| {
                    IamScopeTarget::parse(&change.resource_id.full_name).unwrap_or_else(|| {
                        IamScopeTarget::Project(change.resource_id.project.clone())
                    })
                });
                if change.disposition != ChangeDisposition::WillChange {
                    return (target, Ok((false, "skipped".to_string())), change.clone());
                }
                let result = update_iam_policy_with_retry_at(
                    self.client.as_ref(),
                    &self.endpoints.crm_v3,
                    &target,
                    |policy| mutate_policy_changed(policy, &mutation),
                )
                .await;
                let outcome = match result {
                    Ok((_, changed)) => Ok((
                        changed,
                        if changed {
                            "applied".to_string()
                        } else {
                            "unchanged".to_string()
                        },
                    )),
                    Err(err) => Err(err),
                };
                (target, outcome, change.clone())
            }
        });
        let outcomes = join_all(futures).await;
        let mut applied = 0usize;
        let mut failed = 0usize;
        for (target, outcome, change) in outcomes {
            match outcome {
                Ok((changed, status)) => {
                    if status == "applied" {
                        applied += 1;
                    }
                    results.push(json!({
                        "resource": target.full_resource_name(),
                        "action": change.action,
                        "status": status,
                        "changed": changed,
                    }));
                }
                Err(err) => {
                    failed += 1;
                    let message = err.to_string();
                    warnings.push(format!("{}: {message}", target.resource_path()));
                    results.push(json!({
                        "resource": target.full_resource_name(),
                        "action": change.action,
                        "status": "failed",
                        "error": message,
                    }));
                }
            }
        }
        counts.insert("applied".into(), applied);
        counts.insert("failed".into(), failed);
        emit_event(
            tx,
            DiscoveryEvent::Done {
                total: plan.changes.len(),
            },
        );
        Ok(BatchMutationReport {
            service: "iam".into(),
            dry_run: false,
            counts,
            results,
            warnings,
            timing: Some(timing_stats(started, plan.changes.len())),
        })
    }

    // -----------------------------------------------------------------------
    // 2D. Custom role mutation planning & apply
    // -----------------------------------------------------------------------

    pub async fn plan_role_mutations(
        &self,
        mutation: &IamRoleMutation,
    ) -> Result<IamRoleMutationPlan, GcpApiError> {
        let mut changes = Vec::new();
        let mut warnings = Vec::new();
        let action = role_action(mutation);
        match mutation {
            IamRoleMutation::CreateRole {
                parent,
                role_id,
                title,
                description,
                stage,
                permissions,
            } => {
                if let Some(stage) = stage
                    && !is_valid_stage(stage)
                {
                    warnings.push(format!("invalid role stage {stage}"));
                }
                let name = if parent.parent_path().is_empty() {
                    format!("roles/{role_id}")
                } else {
                    format!("{}/roles/{role_id}", parent.parent_path())
                };
                let mut fields = Vec::new();
                let perms: BTreeSet<String> = permissions.iter().cloned().collect();
                for perm in perms {
                    fields.push(plus_field(&perm));
                }
                if !title.is_empty() {
                    fields.push(FieldDiff {
                        field: "title".into(),
                        before: String::new(),
                        after: title.clone(),
                    });
                }
                if let Some(desc) = description
                    && !desc.is_empty()
                {
                    fields.push(FieldDiff {
                        field: "description".into(),
                        before: String::new(),
                        after: desc.clone(),
                    });
                }
                changes.push(PlannedChange {
                    resource_id: role_resource_id(&name),
                    action: action.to_string(),
                    disposition: ChangeDisposition::WillChange,
                    fields,
                });
            }
            IamRoleMutation::UpdateRolePermissions {
                role_names,
                add_permissions,
                remove_permissions,
                set_permissions,
                title,
                description,
                stage,
                validate_testable_on,
            } => {
                if let Some(stage) = stage
                    && !is_valid_stage(stage)
                {
                    warnings.push(format!("invalid role stage {stage}"));
                }
                let mut unsupported: BTreeSet<String> = BTreeSet::new();
                if let Some(resource) = validate_testable_on
                    && !resource.trim().is_empty()
                {
                    let perms_to_check: Vec<String> = set_permissions
                        .clone()
                        .unwrap_or_else(|| add_permissions.clone());
                    match query_testable_permissions_at(
                        self.client.as_ref(),
                        &self.endpoints.iam,
                        resource,
                    )
                    .await
                    {
                        Ok(testable) => {
                            let by_name: HashMap<&str, &TestablePermission> =
                                testable.iter().map(|p| (p.name.as_str(), p)).collect();
                            for perm in perms_to_check {
                                let supported = by_name.get(perm.as_str()).is_some_and(|p| {
                                    !p.api_disabled
                                        && !p
                                            .custom_roles_support_level
                                            .eq_ignore_ascii_case("NOT_SUPPORTED")
                                });
                                if !supported {
                                    unsupported.insert(perm);
                                }
                            }
                        }
                        Err(err) => {
                            warnings.push(format!(
                                "could not validate testable permissions on {resource}: {err}"
                            ));
                        }
                    }
                    for perm in &unsupported {
                        warnings.push(format!(
                            "permission {perm} is not supported/testable on {resource}"
                        ));
                    }
                }
                let names = sort_dedup_strings(role_names.clone());
                let sem = Arc::new(Semaphore::new(DISCOVERY_CONCURRENCY));
                let futures = names.into_iter().map(|name| {
                    let sem = sem.clone();
                    async move {
                        let _permit = sem.acquire_owned().await.ok();
                        let result =
                            get_role_at(self.client.as_ref(), &self.endpoints.iam, &name).await;
                        (name, result)
                    }
                });
                let fetched = join_all(futures).await;
                for (name, result) in fetched {
                    match result {
                        Ok(role) => {
                            let desired = desired_permissions(
                                &role,
                                add_permissions,
                                remove_permissions,
                                set_permissions.as_deref(),
                            );
                            let fields = role_update_fields(
                                &role,
                                &desired,
                                title.as_deref(),
                                description.as_deref(),
                                stage.as_deref(),
                            );
                            let disposition = if fields.is_empty() {
                                ChangeDisposition::Unchanged
                            } else {
                                ChangeDisposition::WillChange
                            };
                            changes.push(PlannedChange {
                                resource_id: role_resource_id(&name),
                                action: action.to_string(),
                                disposition,
                                fields,
                            });
                        }
                        Err(err)
                            if err.status == 403
                                || err.status == 404
                                || err.is_api_disabled()
                                || err.is_permission_denied() =>
                        {
                            let message = err.to_string();
                            warnings.push(format!("{name}: {message}"));
                            changes.push(PlannedChange {
                                resource_id: role_resource_id(&name),
                                action: action.to_string(),
                                disposition: ChangeDisposition::NotApplicable { reason: message },
                                fields: Vec::new(),
                            });
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
            IamRoleMutation::DeleteRole { role_names }
            | IamRoleMutation::UndeleteRole { role_names } => {
                let deleting = matches!(mutation, IamRoleMutation::DeleteRole { .. });
                let names = sort_dedup_strings(role_names.clone());
                let sem = Arc::new(Semaphore::new(DISCOVERY_CONCURRENCY));
                let futures = names.into_iter().map(|name| {
                    let sem = sem.clone();
                    async move {
                        let _permit = sem.acquire_owned().await.ok();
                        let result =
                            get_role_at(self.client.as_ref(), &self.endpoints.iam, &name).await;
                        (name, result)
                    }
                });
                let fetched = join_all(futures).await;
                for (name, result) in fetched {
                    match result {
                        Ok(role) => {
                            let already = if deleting {
                                role.deleted
                            } else {
                                !role.deleted
                            };
                            let disposition = if already {
                                ChangeDisposition::Unchanged
                            } else {
                                ChangeDisposition::WillChange
                            };
                            let fields = if already {
                                Vec::new()
                            } else {
                                vec![FieldDiff {
                                    field: "deleted".into(),
                                    before: role.deleted.to_string(),
                                    after: deleting.to_string(),
                                }]
                            };
                            changes.push(PlannedChange {
                                resource_id: role_resource_id(&name),
                                action: action.to_string(),
                                disposition,
                                fields,
                            });
                        }
                        Err(err)
                            if err.status == 403
                                || err.status == 404
                                || err.is_api_disabled()
                                || err.is_permission_denied() =>
                        {
                            let message = err.to_string();
                            warnings.push(format!("{name}: {message}"));
                            changes.push(PlannedChange {
                                resource_id: role_resource_id(&name),
                                action: action.to_string(),
                                disposition: ChangeDisposition::NotApplicable { reason: message },
                                fields: Vec::new(),
                            });
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
        }
        Ok(IamRoleMutationPlan {
            mutation: mutation.clone(),
            changes,
            warnings,
        })
    }

    pub async fn apply_role_mutations(
        &self,
        plan: &IamRoleMutationPlan,
        opts: &ApplyOptions,
        tx: Option<&mpsc::Sender<DiscoveryEvent>>,
    ) -> Result<BatchMutationReport, GcpApiError> {
        let started = Instant::now();
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        counts.insert("total".into(), plan.changes.len());
        let will_change = plan
            .changes
            .iter()
            .filter(|c| c.disposition == ChangeDisposition::WillChange)
            .count();
        let unchanged = plan
            .changes
            .iter()
            .filter(|c| c.disposition == ChangeDisposition::Unchanged)
            .count();
        let not_applicable = plan
            .changes
            .iter()
            .filter(|c| matches!(c.disposition, ChangeDisposition::NotApplicable { .. }))
            .count();
        counts.insert("will_change".into(), will_change);
        counts.insert("unchanged".into(), unchanged);
        counts.insert("not_applicable".into(), not_applicable);
        counts.insert("applied".into(), 0);
        counts.insert("failed".into(), 0);
        let mut warnings = plan.warnings.clone();
        let mut results = Vec::new();

        if opts.dry_run {
            for change in &plan.changes {
                results.push(json!({
                    "resource": change.resource_id.full_name,
                    "action": change.action,
                    "disposition": change.disposition,
                    "status": "dry_run",
                }));
            }
            emit_event(
                tx,
                DiscoveryEvent::Done {
                    total: plan.changes.len(),
                },
            );
            return Ok(BatchMutationReport {
                service: "iam".into(),
                dry_run: true,
                counts,
                results,
                warnings,
                timing: Some(timing_stats(started, plan.changes.len())),
            });
        }

        let sem = Arc::new(Semaphore::new(opts.concurrency.max(1)));
        let futures = plan.changes.iter().cloned().map(|change| {
            let sem = sem.clone();
            let mutation = plan.mutation.clone();
            async move {
                let _permit = sem.acquire_owned().await.ok();
                if change.disposition != ChangeDisposition::WillChange {
                    return (change, Ok((false, "skipped".to_string())));
                }
                let role_name = change.resource_id.name.clone();
                let outcome: Result<(bool, String), GcpApiError> = match &mutation {
                    IamRoleMutation::CreateRole {
                        parent,
                        role_id,
                        title,
                        description,
                        stage,
                        permissions,
                    } => {
                        let role = IamRole {
                            name: String::new(),
                            title: title.clone(),
                            description: description.clone().unwrap_or_default(),
                            included_permissions: permissions.clone(),
                            stage: stage.clone(),
                            etag: None,
                            deleted: false,
                        };
                        create_custom_role_at(
                            self.client.as_ref(),
                            &self.endpoints.iam,
                            parent,
                            role_id,
                            &role,
                        )
                        .await
                        .map(|_| (true, "applied".to_string()))
                    }
                    IamRoleMutation::UpdateRolePermissions { .. } => {
                        update_custom_role_with_retry_at(
                            self.client.as_ref(),
                            &self.endpoints.iam,
                            &role_name,
                            |role| apply_role_permission_update(role, &mutation),
                        )
                        .await
                        .map(|(_, changed)| {
                            (
                                changed,
                                if changed {
                                    "applied".to_string()
                                } else {
                                    "unchanged".to_string()
                                },
                            )
                        })
                    }
                    IamRoleMutation::DeleteRole { .. } => delete_custom_role_at(
                        self.client.as_ref(),
                        &self.endpoints.iam,
                        &role_name,
                        None,
                    )
                    .await
                    .map(|_| (true, "applied".to_string())),
                    IamRoleMutation::UndeleteRole { .. } => undelete_custom_role_at(
                        self.client.as_ref(),
                        &self.endpoints.iam,
                        &role_name,
                        None,
                    )
                    .await
                    .map(|_| (true, "applied".to_string())),
                };
                (change, outcome)
            }
        });
        let outcomes = join_all(futures).await;
        let mut applied = 0usize;
        let mut failed = 0usize;
        for (change, outcome) in outcomes {
            match outcome {
                Ok((changed, status)) => {
                    if status == "applied" {
                        applied += 1;
                    }
                    results.push(json!({
                        "resource": change.resource_id.full_name,
                        "action": change.action,
                        "status": status,
                        "changed": changed,
                    }));
                }
                Err(err) => {
                    failed += 1;
                    let message = err.to_string();
                    warnings.push(format!("{}: {message}", change.resource_id.name));
                    results.push(json!({
                        "resource": change.resource_id.full_name,
                        "action": change.action,
                        "status": "failed",
                        "error": message,
                    }));
                }
            }
        }
        counts.insert("applied".into(), applied);
        counts.insert("failed".into(), failed);
        emit_event(
            tx,
            DiscoveryEvent::Done {
                total: plan.changes.len(),
            },
        );
        Ok(BatchMutationReport {
            service: "iam".into(),
            dry_run: false,
            counts,
            results,
            warnings,
            timing: Some(timing_stats(started, plan.changes.len())),
        })
    }
}

fn sort_dedup_strings(mut items: Vec<String>) -> Vec<String> {
    items.sort();
    items.dedup();
    items
}

fn service_account_summary_from(
    account: ServiceAccount,
    keys: Vec<ServiceAccountKey>,
) -> ServiceAccountSummary {
    let now = jiff::Timestamp::now();
    let key_age = |key: &ServiceAccountKey| -> Option<u64> {
        let ts = key
            .valid_after_time
            .as_deref()
            .and_then(|s| s.parse::<jiff::Timestamp>().ok())?;
        let secs = (now - ts).as_secs();
        Some(u64::try_from(secs.max(0) / 86_400).unwrap_or(0))
    };
    let oldest_key_age_days = keys.iter().filter_map(key_age).max();
    let user_managed_keys: Vec<ServiceAccountKey> = keys
        .iter()
        .filter(|k| k.key_type.eq_ignore_ascii_case("USER_MANAGED"))
        .cloned()
        .collect();
    let oldest_user_managed_key_age_days = user_managed_keys.iter().filter_map(key_age).max();
    ServiceAccountSummary {
        name: account.name,
        email: account.email,
        project_id: account.project_id,
        display_name: account.display_name,
        description: account.description,
        disabled: account.disabled,
        keys,
        user_managed_keys,
        oldest_key_age_days,
        oldest_user_managed_key_age_days,
    }
}

fn record_order(a: &IamBindingRecord, b: &IamBindingRecord) -> std::cmp::Ordering {
    a.scope
        .cmp(&b.scope)
        .then_with(|| a.role.cmp(&b.role))
        .then_with(|| a.member.cmp(&b.member))
        .then_with(|| condition_sort_key(&a.condition).cmp(&condition_sort_key(&b.condition)))
}

fn condition_suffix(condition: &Option<IamCondition>) -> String {
    match condition {
        Some(c) => format!(" [condition: {} | {}]", c.title, c.expression),
        None => String::new(),
    }
}

fn build_parent_map(tree: &ScopeTree) -> HashMap<IamScopeTarget, IamScopeTarget> {
    fn walk(
        node: &kctl_core::scope::HierarchyNode,
        parent: Option<IamScopeTarget>,
        map: &mut HashMap<IamScopeTarget, IamScopeTarget>,
    ) {
        let scope = match node.kind {
            NodeKind::Org => IamScopeTarget::Organization(node.id.clone()),
            NodeKind::Folder => IamScopeTarget::Folder(node.id.clone()),
            NodeKind::Project => IamScopeTarget::Project(node.id.clone()),
        };
        if let Some(parent) = parent {
            map.insert(scope.clone(), parent);
        }
        for child in &node.children {
            walk(child, Some(scope.clone()), map);
        }
    }
    let mut map = HashMap::new();
    for root in &tree.roots {
        walk(root, None, &mut map);
    }
    for project in &tree.projects {
        let scope = IamScopeTarget::Project(project.project_id.clone());
        if map.contains_key(&scope) {
            continue;
        }
        if let Some(parent) = &project.parent {
            let parent_scope = match parent.kind {
                NodeKind::Org => IamScopeTarget::Organization(parent.id.clone()),
                NodeKind::Folder => IamScopeTarget::Folder(parent.id.clone()),
                NodeKind::Project => IamScopeTarget::Project(parent.id.clone()),
            };
            map.insert(scope, parent_scope);
        } else if let Some(org) = &tree
            .projects
            .iter()
            .find(|p| p.project_id == project.project_id)
            .and_then(|p| p.ancestry_ids.first())
        {
            let _ = org;
        }
    }
    map
}

fn is_ancestor_scope(
    ancestor: &IamScopeTarget,
    node: &IamScopeTarget,
    parent_map: &HashMap<IamScopeTarget, IamScopeTarget>,
    spec: &ScopeSpec,
    bindings: &[IamBindingRecord],
) -> bool {
    if ancestor == node {
        return false;
    }
    let mut current = node.clone();
    let mut seen: HashSet<IamScopeTarget> = HashSet::new();
    while seen.insert(current.clone()) {
        match parent_map.get(&current) {
            Some(parent) => {
                if parent == ancestor {
                    return true;
                }
                current = parent.clone();
            }
            None => break,
        }
    }
    match ancestor {
        IamScopeTarget::Organization(org) => {
            if spec.org.as_deref() == Some(org.as_str()) {
                return true;
            }
            bindings.iter().any(|b| {
                &b.scope == node
                    && b.organization
                        .as_deref()
                        .is_some_and(|o| o == format!("organizations/{org}"))
            })
        }
        IamScopeTarget::Folder(folder) => {
            if spec.folders.iter().any(|f| f == folder) {
                return true;
            }
            bindings.iter().any(|b| {
                &b.scope == node && b.folders.iter().any(|f| f == &format!("folders/{folder}"))
            })
        }
        IamScopeTarget::Project(_) => false,
    }
}

// ---------------------------------------------------------------------------
// Mutation types and pure policy engine
// ---------------------------------------------------------------------------

/// Policy binding mutation delta.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IamPolicyMutation {
    Grant {
        members: Vec<String>,
        roles: Vec<String>,
        condition: Option<IamCondition>,
    },
    Revoke {
        members: Vec<String>,
        roles: Vec<String>,
        condition_title: Option<String>,
        all_conditions: bool,
    },
    SyncRoles {
        member: String,
        desired_roles: Vec<String>,
        condition: Option<IamCondition>,
    },
}

/// Planned IAM policy mutations across targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IamMutationPlan {
    pub mutation: IamPolicyMutation,
    pub targets: Vec<IamScopeTarget>,
    pub changes: Vec<PlannedChange>,
    pub warnings: Vec<String>,
}

/// Custom role mutation delta (single or bulk).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IamRoleMutation {
    CreateRole {
        parent: RoleParent,
        role_id: String,
        title: String,
        description: Option<String>,
        stage: Option<String>,
        permissions: Vec<String>,
    },
    UpdateRolePermissions {
        role_names: Vec<String>,
        add_permissions: Vec<String>,
        remove_permissions: Vec<String>,
        set_permissions: Option<Vec<String>>,
        title: Option<String>,
        description: Option<String>,
        stage: Option<String>,
        validate_testable_on: Option<String>,
    },
    DeleteRole {
        role_names: Vec<String>,
    },
    UndeleteRole {
        role_names: Vec<String>,
    },
}

/// Planned custom role mutations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IamRoleMutationPlan {
    pub mutation: IamRoleMutation,
    pub changes: Vec<PlannedChange>,
    pub warnings: Vec<String>,
}

fn policy_action(mutation: &IamPolicyMutation) -> &'static str {
    match mutation {
        IamPolicyMutation::Grant { .. } => "grant",
        IamPolicyMutation::Revoke { .. } => "revoke",
        IamPolicyMutation::SyncRoles { .. } => "sync_roles",
    }
}

fn role_action(mutation: &IamRoleMutation) -> &'static str {
    match mutation {
        IamRoleMutation::CreateRole { .. } => "create_role",
        IamRoleMutation::UpdateRolePermissions { .. } => "update_role_permissions",
        IamRoleMutation::DeleteRole { .. } => "delete_role",
        IamRoleMutation::UndeleteRole { .. } => "undelete_role",
    }
}

fn target_resource_id(target: &IamScopeTarget) -> ResourceId {
    ResourceId {
        provider: None,
        service: "iam".into(),
        project: target.id().to_string(),
        location: String::new(),
        name: target.resource_path(),
        full_name: target.full_resource_name(),
    }
}

fn role_resource_id(name: &str) -> ResourceId {
    ResourceId {
        provider: None,
        service: "iam".into(),
        project: RoleParent::from_role_name(name)
            .parent_path()
            .split('/')
            .nth(1)
            .unwrap_or("")
            .to_string(),
        location: String::new(),
        name: name.to_string(),
        full_name: format!("//iam.googleapis.com/{}", name.trim_matches('/')),
    }
}

fn plus_field(perm: &str) -> FieldDiff {
    let notation = format!("+ {perm}");
    FieldDiff {
        field: notation.clone(),
        before: String::new(),
        after: notation,
    }
}

fn minus_field(perm: &str) -> FieldDiff {
    let notation = format!("- {perm}");
    FieldDiff {
        field: notation.clone(),
        before: notation,
        after: String::new(),
    }
}

fn add_binding_field(role: &str, member: &str, condition: &Option<IamCondition>) -> FieldDiff {
    let suffix = if condition.is_some() { " [cond]" } else { "" };
    let notation = format!("+ {role} ({member}){suffix}");
    FieldDiff {
        field: notation.clone(),
        before: String::new(),
        after: notation,
    }
}

fn remove_binding_field(role: &str, member: &str) -> FieldDiff {
    let notation = format!("- {role} ({member})");
    FieldDiff {
        field: notation.clone(),
        before: notation,
        after: String::new(),
    }
}

fn conditions_match(a: &Option<IamCondition>, b: &Option<IamCondition>) -> bool {
    a == b
}

fn apply_grant(
    policy: &mut IamPolicy,
    members: &[String],
    roles: &[String],
    condition: &Option<IamCondition>,
    fields: &mut Vec<FieldDiff>,
) {
    let members = sort_dedup_strings(members.to_vec());
    let roles = sort_dedup_strings(roles.to_vec());
    for role in &roles {
        for member in &members {
            let existing = policy
                .bindings
                .iter_mut()
                .find(|b| &b.role == role && conditions_match(&b.condition, condition));
            if let Some(binding) = existing {
                if !binding.members.contains(member) {
                    binding.members.push(member.clone());
                    binding.members.sort();
                    fields.push(add_binding_field(role, member, condition));
                }
            } else {
                policy.bindings.push(IamBinding {
                    role: role.clone(),
                    members: vec![member.clone()],
                    condition: condition.clone(),
                });
                fields.push(add_binding_field(role, member, condition));
            }
        }
    }
}

fn apply_revoke(
    policy: &mut IamPolicy,
    members: &[String],
    roles: &[String],
    condition_title: Option<&str>,
    all_conditions: bool,
    fields: &mut Vec<FieldDiff>,
) {
    let members = sort_dedup_strings(members.to_vec());
    let roles = sort_dedup_strings(roles.to_vec());
    for role in &roles {
        for member in &members {
            let mut removed_any = false;
            for binding in &mut policy.bindings {
                if &binding.role != role {
                    continue;
                }
                let condition_ok = if all_conditions {
                    true
                } else if let Some(title) = condition_title {
                    binding.condition.as_ref().is_some_and(|c| c.title == title)
                } else {
                    binding.condition.is_none()
                };
                if !condition_ok {
                    continue;
                }
                if let Some(pos) = binding.members.iter().position(|m| m == member) {
                    binding.members.remove(pos);
                    removed_any = true;
                }
            }
            policy.bindings.retain(|b| !b.members.is_empty());
            if removed_any {
                fields.push(remove_binding_field(role, member));
            }
        }
    }
}

fn apply_sync_roles(
    policy: &mut IamPolicy,
    member: &str,
    desired_roles: &[String],
    condition: &Option<IamCondition>,
    fields: &mut Vec<FieldDiff>,
) {
    let desired: BTreeSet<String> = desired_roles.iter().cloned().collect();
    let mut removed_roles: BTreeSet<String> = BTreeSet::new();
    for binding in &mut policy.bindings {
        if binding.members.iter().any(|m| m == member) && !desired.contains(&binding.role) {
            binding.members.retain(|m| m != member);
            removed_roles.insert(binding.role.clone());
        }
    }
    policy.bindings.retain(|b| !b.members.is_empty());
    for role in removed_roles {
        fields.push(remove_binding_field(&role, member));
    }
    apply_grant(
        policy,
        &[member.to_string()],
        &desired.into_iter().collect::<Vec<_>>(),
        condition,
        fields,
    );
}

/// Apply a logical mutation to a policy, returning the new policy and exact diffs.
pub fn mutate_policy(
    policy: &IamPolicy,
    mutation: &IamPolicyMutation,
) -> (IamPolicy, Vec<FieldDiff>) {
    let mut next = policy.clone();
    let mut fields = Vec::new();
    match mutation {
        IamPolicyMutation::Grant {
            members,
            roles,
            condition,
        } => apply_grant(&mut next, members, roles, condition, &mut fields),
        IamPolicyMutation::Revoke {
            members,
            roles,
            condition_title,
            all_conditions,
        } => apply_revoke(
            &mut next,
            members,
            roles,
            condition_title.as_deref(),
            *all_conditions,
            &mut fields,
        ),
        IamPolicyMutation::SyncRoles {
            member,
            desired_roles,
            condition,
        } => apply_sync_roles(&mut next, member, desired_roles, condition, &mut fields),
    }
    if !fields.is_empty() {
        next.version = 3;
    }
    (next, fields)
}

/// Apply mutation in place for retry closures.
pub fn mutate_policy_changed(policy: &mut IamPolicy, mutation: &IamPolicyMutation) -> bool {
    let (next, fields) = mutate_policy(policy, mutation);
    if fields.is_empty() {
        false
    } else {
        *policy = next;
        true
    }
}

fn risky_grant_warnings(target: &IamScopeTarget, mutation: &IamPolicyMutation) -> Vec<String> {
    let mut warnings = Vec::new();
    let mut members: Vec<&str> = Vec::new();
    let mut roles: Vec<&str> = Vec::new();
    match mutation {
        IamPolicyMutation::Grant {
            members: ms,
            roles: rs,
            condition,
        } => {
            if condition.is_some() {
                return warnings;
            }
            members.extend(ms.iter().map(String::as_str));
            roles.extend(rs.iter().map(String::as_str));
        }
        IamPolicyMutation::SyncRoles {
            member,
            desired_roles,
            condition,
        } => {
            if condition.is_some() {
                return warnings;
            }
            members.push(member.as_str());
            roles.extend(desired_roles.iter().map(String::as_str));
        }
        IamPolicyMutation::Revoke { .. } => return warnings,
    }
    for member in members {
        if member == "allUsers" || member == "allAuthenticatedUsers" {
            warnings.push(format!(
                "risky grant: public access ({member}) on {}",
                target.resource_path()
            ));
        }
    }
    for role in roles {
        if (role == "roles/owner" || role == "roles/editor" || is_admin_role(role))
            && (matches!(target, IamScopeTarget::Organization(_))
                || role == "roles/owner"
                || role == "roles/editor")
        {
            warnings.push(format!(
                "risky grant: {} on {}",
                role,
                target.resource_path()
            ));
        }
    }
    warnings
}

fn is_valid_stage(stage: &str) -> bool {
    matches!(
        stage.to_ascii_uppercase().as_str(),
        "ALPHA" | "BETA" | "GA" | "DEPRECATED" | "DISABLED" | "EAP"
    )
}

fn desired_permissions(
    role: &IamRole,
    add: &[String],
    remove: &[String],
    set: Option<&[String]>,
) -> Vec<String> {
    let mut perms: BTreeSet<String> = match set {
        Some(list) => list.iter().cloned().collect(),
        None => role.included_permissions.iter().cloned().collect(),
    };
    for perm in add {
        perms.insert(perm.clone());
    }
    for perm in remove {
        perms.remove(perm);
    }
    perms.into_iter().collect()
}

fn role_update_fields(
    role: &IamRole,
    desired: &[String],
    title: Option<&str>,
    description: Option<&str>,
    stage: Option<&str>,
) -> Vec<FieldDiff> {
    let current: BTreeSet<&String> = role.included_permissions.iter().collect();
    let next: BTreeSet<&String> = desired.iter().collect();
    let mut fields = Vec::new();
    for perm in next.difference(&current) {
        fields.push(plus_field(perm));
    }
    for perm in current.difference(&next) {
        fields.push(minus_field(perm));
    }
    if let Some(title) = title
        && title != role.title
    {
        fields.push(FieldDiff {
            field: "title".into(),
            before: role.title.clone(),
            after: title.to_string(),
        });
    }
    if let Some(desc) = description
        && desc != role.description
    {
        fields.push(FieldDiff {
            field: "description".into(),
            before: role.description.clone(),
            after: desc.to_string(),
        });
    }
    if let Some(stage) = stage
        && role.stage.as_deref() != Some(stage)
    {
        fields.push(FieldDiff {
            field: "stage".into(),
            before: role.stage.clone().unwrap_or_default(),
            after: stage.to_string(),
        });
    }
    fields
}

fn apply_role_permission_update(role: &mut IamRole, mutation: &IamRoleMutation) -> bool {
    let IamRoleMutation::UpdateRolePermissions {
        add_permissions,
        remove_permissions,
        set_permissions,
        title,
        description,
        stage,
        ..
    } = mutation
    else {
        return false;
    };
    let desired = desired_permissions(
        role,
        add_permissions,
        remove_permissions,
        set_permissions.as_deref(),
    );
    let old: BTreeSet<String> = role.included_permissions.iter().cloned().collect();
    let new: BTreeSet<String> = desired.iter().cloned().collect();
    let mut changed = false;
    if old != new {
        role.included_permissions = desired;
        changed = true;
    }
    if let Some(title) = title
        && title != &role.title
    {
        role.title = title.clone();
        changed = true;
    }
    if let Some(desc) = description
        && desc != &role.description
    {
        role.description = desc.clone();
        changed = true;
    }
    if let Some(stage) = stage
        && role.stage.as_deref() != Some(stage.as_str())
    {
        role.stage = Some(stage.clone());
        changed = true;
    }
    changed
}

fn timing_stats(started: Instant, completed: usize) -> TimingStats {
    let total = started.elapsed().as_secs_f64();
    TimingStats {
        total_wall_seconds: total,
        completed_count: completed,
        min_seconds: if completed > 0 { Some(total) } else { None },
        avg_seconds: if completed > 0 {
            Some(total / completed as f64)
        } else {
            None
        },
        max_seconds: if completed > 0 { Some(total) } else { None },
    }
}
