//! Cloud Asset Inventory v1: scope-native searchAllResources streaming.
//!
//! CAI accepts organizations/{id}, folders/{id} or projects/{id} directly —
//! one paginated HTTP/2 stream covers an entire org/folder fleet (Strategy A
//! of the multi-scope engine, docs/plan/01 section 3.3).

use std::time::Duration;

use futures::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use kctl_core::scope::CaiScope;

use crate::client::{GcpClient, RequestOpts};
use crate::error::GcpApiError;
use crate::iam::{IamBinding, IamPolicy};

const DEFAULT_CAI_BASE: &str = "https://cloudasset.googleapis.com";
const CAI_READ_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_PAGE_SIZE: u32 = 500;

/// CAI endpoint (KCTL_CAI_ENDPOINT override for tests/emulators).
pub fn cai_base() -> String {
    std::env::var("KCTL_CAI_ENDPOINT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_CAI_BASE.into())
}

/// searchAllResources options.
#[derive(Debug, Clone, Default)]
pub struct CaiSearchOpts {
    /// Server-side asset type filter (repeatable), e.g. run.googleapis.com/Service.
    pub asset_types: Vec<String>,
    /// CAI query syntax (labels, state, location, displayName, network, ...).
    pub query: Option<String>,
    pub page_size: Option<u32>,
}

/// Lazy stream of searchAllResources pages ("results" arrays) for one CAI scope.
/// Always quota-bearing (x-goog-user-project) with 60s read timeout.
pub fn search_resources_stream<'a>(
    client: &'a GcpClient,
    scope: &CaiScope,
    opts: &CaiSearchOpts,
) -> impl futures::Stream<Item = Result<Vec<Value>, GcpApiError>> + use<'a> {
    search_resources_stream_at(client, &cai_base(), scope, opts)
}

/// searchAllResources against an explicit API base (tests / adapter override).
pub fn search_resources_stream_at<'a>(
    client: &'a GcpClient,
    base: &str,
    scope: &CaiScope,
    opts: &CaiSearchOpts,
) -> impl futures::Stream<Item = Result<Vec<Value>, GcpApiError>> + use<'a> {
    let url = format!(
        "{}/v1/{}:searchAllResources",
        base.trim_end_matches('/'),
        scope.as_path()
    );
    let mut params: Vec<(String, String)> = vec![("readMask".into(), "*".into())];
    for t in &opts.asset_types {
        params.push(("assetTypes".into(), t.clone()));
    }
    if let Some(q) = &opts.query
        && !q.trim().is_empty()
    {
        params.push(("query".into(), q.clone()));
    }
    client.iter_pages_opts(
        &url,
        "results",
        params,
        opts.page_size.unwrap_or(DEFAULT_PAGE_SIZE),
        true,
        Some(CAI_READ_TIMEOUT),
    )
}

// ---------------------------------------------------------------------------
// IAM policy search & analysis (searchAllIamPolicies / analyzeIamPolicy)
// ---------------------------------------------------------------------------

const CAI_ANALYZE_TIMEOUT: Duration = Duration::from_secs(60);

/// Options for `v1/{scope}:searchAllIamPolicies`.
#[derive(Debug, Clone, Default)]
pub struct CaiIamSearchOpts {
    /// CAI query syntax (principal, role, permission, member, ...).
    pub query: Option<String>,
    /// Server-side asset type filter (repeatable), e.g.
    /// `cloudresourcemanager.googleapis.com/Project`.
    pub asset_types: Vec<String>,
    /// Result ordering, e.g. `resource` or `policy`.
    pub order_by: Option<String>,
    pub page_size: Option<u32>,
}

/// Deserialize a CAI `folders` field that may be a single string or array.
fn deserialize_string_or_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<Value>::deserialize(deserializer)?;
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(s)) => Ok(vec![s]),
        Some(Value::Array(items)) => Ok(items
            .into_iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect()),
        Some(_) => Ok(Vec::new()),
    }
}

/// One `searchAllIamPolicies` result: a resource plus its IAM policy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IamPolicySearchResult {
    /// Full resource name, e.g. `//cloudresourcemanager.googleapis.com/projects/123`.
    #[serde(default)]
    pub resource: String,
    /// CAI asset type of the policy-bearing resource.
    #[serde(default)]
    pub asset_type: Option<String>,
    /// Owning project in `projects/{number}` form (empty for org/folder policies).
    #[serde(default)]
    pub project: Option<String>,
    /// Owning folders in `folders/{number}` form.
    #[serde(
        default,
        alias = "folder",
        deserialize_with = "deserialize_string_or_vec"
    )]
    pub folders: Vec<String>,
    /// Owning organization in `organizations/{number}` form.
    #[serde(default)]
    pub organization: Option<String>,
    /// The policy attached to the resource (bindings, etag, version, auditConfigs).
    #[serde(default)]
    pub policy: IamPolicy,
    /// Search explanation (why the result matched the query).
    #[serde(default)]
    pub explanation: Option<Value>,
}

impl IamPolicySearchResult {
    /// Policy bindings.
    pub fn bindings(&self) -> &[IamBinding] {
        &self.policy.bindings
    }

    /// The resource/scope path (`organizations/1`, `folders/2`, `projects/3`).
    pub fn scope_path(&self) -> Option<String> {
        if let Some(org) = self.organization.as_deref().filter(|s| !s.is_empty()) {
            return Some(org.to_string());
        }
        if let Some(folder) = self.folders.iter().find(|s| !s.is_empty()) {
            return Some(folder.to_string());
        }
        if let Some(project) = self.project.as_deref().filter(|s| !s.is_empty()) {
            return Some(project.to_string());
        }
        if self.resource.is_empty() {
            return None;
        }
        let trimmed = self.resource.trim_start_matches("//");
        Some(
            trimmed
                .find('/')
                .map(|idx| trimmed[idx + 1..].to_string())
                .unwrap_or_else(|| trimmed.to_string()),
        )
    }
}

/// Lazy stream of `searchAllIamPolicies` pages for one CAI scope.
/// Quota-bearing (x-goog-user-project) with 60s read timeout.
pub fn search_iam_policies_stream<'a>(
    client: &'a GcpClient,
    scope: &CaiScope,
    opts: &CaiIamSearchOpts,
) -> impl futures::Stream<Item = Result<Vec<IamPolicySearchResult>, GcpApiError>> + use<'a> {
    search_iam_policies_stream_at(client, &cai_base(), scope, opts)
}

/// `searchAllIamPolicies` against an explicit API base (tests / adapter override).
pub fn search_iam_policies_stream_at<'a>(
    client: &'a GcpClient,
    base: &str,
    scope: &CaiScope,
    opts: &CaiIamSearchOpts,
) -> impl futures::Stream<Item = Result<Vec<IamPolicySearchResult>, GcpApiError>> + use<'a> {
    let url = format!(
        "{}/v1/{}:searchAllIamPolicies",
        base.trim_end_matches('/'),
        scope.as_path()
    );
    let mut params: Vec<(String, String)> = Vec::new();
    for t in &opts.asset_types {
        params.push(("assetTypes".into(), t.clone()));
    }
    if let Some(q) = &opts.query
        && !q.trim().is_empty()
    {
        params.push(("query".into(), q.clone()));
    }
    if let Some(order) = &opts.order_by
        && !order.trim().is_empty()
    {
        params.push(("orderBy".into(), order.clone()));
    }
    client
        .iter_pages_opts(
            &url,
            "results",
            params,
            opts.page_size.unwrap_or(DEFAULT_PAGE_SIZE),
            true,
            Some(CAI_READ_TIMEOUT),
        )
        .map(|page| {
            let values = page?;
            values
                .into_iter()
                .map(|v| {
                    serde_json::from_value::<IamPolicySearchResult>(v).map_err(|e| {
                        GcpApiError::transport(format!("invalid searchAllIamPolicies result: {e}"))
                    })
                })
                .collect()
        })
}

/// Options for `v1/{scope}:analyzeIamPolicy`.
#[derive(Debug, Clone, Default)]
pub struct CaiIamAnalyzeOpts {
    /// Identity to analyze, e.g. `user:alice@example.com`.
    pub identity: Option<String>,
    /// Full resource name of the resource to analyze.
    pub full_resource_name: Option<String>,
    /// Roles to match (access selector).
    pub roles: Vec<String>,
    /// Permissions to match (access selector).
    pub permissions: Vec<String>,
    /// Expand Google groups in results.
    pub expand_groups: bool,
    /// Expand role bindings to their permissions.
    pub expand_roles: bool,
    /// Expand resources to descendants.
    pub expand_resources: bool,
    /// Emit resource edges.
    pub output_resource_edges: bool,
    /// Emit group edges.
    pub output_group_edges: bool,
}

/// Response of `analyzeIamPolicy`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IamPolicyAnalysisResponse {
    #[serde(default)]
    pub main_analysis: Option<IamPolicyAnalysis>,
    #[serde(default)]
    pub service_account_impersonation_analysis: Vec<IamPolicyAnalysis>,
    #[serde(default)]
    pub fully_explored: bool,
    #[serde(default)]
    pub non_critical_errors: Vec<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// One grouped analysis (query + results + non-critical errors).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IamPolicyAnalysis {
    #[serde(default)]
    pub analysis_query: Option<Value>,
    #[serde(default)]
    pub analysis_results: Vec<IamPolicyAnalysisResult>,
    #[serde(default)]
    pub fully_explored: bool,
    #[serde(default)]
    pub non_critical_errors: Vec<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// One analyzed IAM binding attached to a resource.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IamPolicyAnalysisResult {
    #[serde(default)]
    pub attached_resource_full_name: Option<String>,
    #[serde(default)]
    pub iam_binding: Option<IamBinding>,
    #[serde(default)]
    pub identity_list: Option<Value>,
    #[serde(default)]
    pub access_control_lists: Vec<Value>,
    #[serde(default)]
    pub fully_explored: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

fn analyze_params(opts: &CaiIamAnalyzeOpts) -> Vec<(String, String)> {
    let mut params: Vec<(String, String)> = Vec::new();
    if let Some(identity) = &opts.identity
        && !identity.trim().is_empty()
    {
        params.push((
            "analysisQuery.identitySelector.identity".into(),
            identity.clone(),
        ));
    }
    for role in &opts.roles {
        params.push(("analysisQuery.accessSelector.roles".into(), role.clone()));
    }
    for permission in &opts.permissions {
        params.push((
            "analysisQuery.accessSelector.permissions".into(),
            permission.clone(),
        ));
    }
    if let Some(resource) = &opts.full_resource_name
        && !resource.trim().is_empty()
    {
        params.push((
            "analysisQuery.resourceSelector.fullResourceName".into(),
            resource.clone(),
        ));
    }
    let mut flag = |key: &str, value: bool| {
        if value {
            params.push((key.into(), "true".into()));
        }
    };
    flag("analysisQuery.options.expandGroups", opts.expand_groups);
    flag("analysisQuery.options.expandRoles", opts.expand_roles);
    flag(
        "analysisQuery.options.expandResources",
        opts.expand_resources,
    );
    flag(
        "analysisQuery.options.outputGroupEdges",
        opts.output_group_edges,
    );
    flag(
        "analysisQuery.options.outputResourceEdges",
        opts.output_resource_edges,
    );
    params
}

/// `analyzeIamPolicy` for one CAI scope (standard/env CAI endpoint).
pub async fn analyze_iam_policy(
    client: &GcpClient,
    scope: &CaiScope,
    opts: &CaiIamAnalyzeOpts,
) -> Result<IamPolicyAnalysisResponse, GcpApiError> {
    analyze_iam_policy_at(client, &cai_base(), scope, opts).await
}

/// `analyzeIamPolicy` against an explicit API base (tests / adapter override).
pub async fn analyze_iam_policy_at(
    client: &GcpClient,
    base: &str,
    scope: &CaiScope,
    opts: &CaiIamAnalyzeOpts,
) -> Result<IamPolicyAnalysisResponse, GcpApiError> {
    let url = format!(
        "{}/v1/{}:analyzeIamPolicy",
        base.trim_end_matches('/'),
        scope.as_path()
    );
    let value = client
        .request(
            reqwest::Method::GET,
            &url,
            RequestOpts {
                params: analyze_params(opts),
                body: None,
                quota: true,
                timeout: Some(CAI_ANALYZE_TIMEOUT),
            },
        )
        .await?;
    let mut response: IamPolicyAnalysisResponse = serde_json::from_value(value)
        .map_err(|e| GcpApiError::transport(format!("invalid analyzeIamPolicy response: {e}")))?;
    if response.non_critical_errors.is_empty()
        && let Some(main) = &response.main_analysis
    {
        response.non_critical_errors = main.non_critical_errors.clone();
    }
    Ok(response)
}
