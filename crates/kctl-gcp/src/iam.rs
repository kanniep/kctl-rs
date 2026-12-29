//! IAM / Cloud Resource Manager v3 IAM policy, custom role and service account helpers.
//!
//! Policy reads always request `requestedPolicyVersion: 3` so conditional
//! bindings and auditConfigs are returned intact. Writes preserve the fetched
//! policy (bindings, conditions, auditConfigs, etag, unknown fields) and retry
//! on HTTP 409 / ETag conflicts by re-reading and re-applying the caller's
//! mutation closure (bounded to 3 retries).

use std::fmt;
use std::time::Duration;

use reqwest::Method;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use kctl_core::scope::CaiScope;

use crate::client::{GcpClient, RequestOpts};
use crate::error::GcpApiError;

const DEFAULT_CRM_V3_BASE: &str = "https://cloudresourcemanager.googleapis.com";
const DEFAULT_IAM_BASE: &str = "https://iam.googleapis.com";
const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_ROLE_PAGE_SIZE: u32 = 200;
const DEFAULT_SA_PAGE_SIZE: u32 = 100;
const DEFAULT_TESTABLE_PERMISSION_PAGE_SIZE: u32 = 1000;

/// Maximum number of read-modify-write attempts (initial + 3 retries).
pub const MAX_WRITE_ATTEMPTS: usize = 4;

/// CRM v3 endpoint (`KCTL_CRM_V3_ENDPOINT` override for tests/emulators).
pub fn crm_v3_base() -> String {
    env_base("KCTL_CRM_V3_ENDPOINT", DEFAULT_CRM_V3_BASE)
}

/// IAM Admin v1 endpoint (`KCTL_IAM_ENDPOINT` override for tests/emulators).
pub fn iam_base() -> String {
    env_base("KCTL_IAM_ENDPOINT", DEFAULT_IAM_BASE)
}

fn env_base(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| default.to_string())
}

fn parse_json<T: DeserializeOwned>(value: Value, what: &str) -> Result<T, GcpApiError> {
    serde_json::from_value(value)
        .map_err(|e| GcpApiError::transport(format!("invalid {what} response: {e}")))
}

fn conflict_delay(attempt: usize) -> Duration {
    Duration::from_millis(20 * (attempt as u64 + 1))
}

// ---------------------------------------------------------------------------
// Scope targets & policy model
// ---------------------------------------------------------------------------

/// A CRM v3 IAM-bearing scope target (organization, folder or project).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IamScopeTarget {
    Organization(String),
    Folder(String),
    Project(String),
}

impl IamScopeTarget {
    pub fn organization(id: impl Into<String>) -> Self {
        Self::Organization(id.into())
    }

    pub fn folder(id: impl Into<String>) -> Self {
        Self::Folder(id.into())
    }

    pub fn project(id: impl Into<String>) -> Self {
        Self::Project(id.into())
    }

    /// Lowercase scope kind: `organization`, `folder` or `project`.
    pub fn scope_type(&self) -> &'static str {
        match self {
            Self::Organization(_) => "organization",
            Self::Folder(_) => "folder",
            Self::Project(_) => "project",
        }
    }

    /// Raw identifier (numeric org/folder id or project id/number).
    pub fn id(&self) -> &str {
        match self {
            Self::Organization(id) | Self::Folder(id) | Self::Project(id) => id,
        }
    }

    /// CRM resource path, e.g. `organizations/123`, `folders/456`, `projects/my-proj`.
    pub fn resource_path(&self) -> String {
        match self {
            Self::Organization(id) => format!("organizations/{id}"),
            Self::Folder(id) => format!("folders/{id}"),
            Self::Project(id) => format!("projects/{id}"),
        }
    }

    /// Alias for [`resource_path`](Self::resource_path) used by CRM v3 calls.
    pub fn crm_v3_path(&self) -> String {
        self.resource_path()
    }

    /// Full resource name (`//cloudresourcemanager.googleapis.com/...`).
    pub fn full_resource_name(&self) -> String {
        format!(
            "//cloudresourcemanager.googleapis.com/{}",
            self.resource_path()
        )
    }

    /// Human-readable display label, e.g. `organization:123`.
    pub fn display(&self) -> String {
        format!("{}:{}", self.scope_type(), self.id())
    }

    /// Convert a CAI scope into a CRM v3 IAM target.
    pub fn from_cai_scope(scope: &CaiScope) -> Self {
        match scope {
            CaiScope::Organization(id) => Self::organization(id.clone()),
            CaiScope::Folder(id) => Self::folder(id.clone()),
            CaiScope::Project(id) => Self::project(id.clone()),
        }
    }

    /// Parse `organizations/1`, `organization/1`, `org:1`, `folders/2`,
    /// `projects/3`, `project:3` or full CRM resource names.
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let trimmed = trimmed.trim_start_matches("//");
        let trimmed = trimmed
            .strip_prefix("cloudresourcemanager.googleapis.com/")
            .unwrap_or(trimmed);
        let trimmed = trimmed.trim_matches('/');
        if let Some(id) = trimmed
            .strip_prefix("organizations/")
            .or_else(|| trimmed.strip_prefix("organization/"))
            .or_else(|| trimmed.strip_prefix("org:"))
            .or_else(|| trimmed.strip_prefix("org/"))
            && !id.is_empty()
        {
            return Some(Self::organization(id));
        }
        if let Some(id) = trimmed
            .strip_prefix("folders/")
            .or_else(|| trimmed.strip_prefix("folder/"))
            .or_else(|| trimmed.strip_prefix("folder:"))
            && !id.is_empty()
        {
            return Some(Self::folder(id));
        }
        if let Some(id) = trimmed
            .strip_prefix("projects/")
            .or_else(|| trimmed.strip_prefix("project/"))
            .or_else(|| trimmed.strip_prefix("project:"))
            && !id.is_empty()
        {
            return Some(Self::project(id));
        }
        None
    }
}

impl fmt::Display for IamScopeTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display())
    }
}

/// IAM binding condition (`google.type.Expr`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IamCondition {
    #[serde(default)]
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub expression: String,
}

impl IamCondition {
    /// Build a time-bound condition expiring at `expires_at_rfc3339`.
    pub fn temporary_until(title: &str, expires_at_rfc3339: &str) -> Self {
        Self {
            title: title.to_string(),
            description: Some(format!("Temporary access until {expires_at_rfc3339}")),
            expression: format!(
                "request.time < timestamp(\"{}\")",
                expires_at_rfc3339.replace('"', "")
            ),
        }
    }

    /// Build a time-bound condition expiring `hours` from now.
    pub fn temporary_for_hours(title: &str, hours: u64) -> Self {
        let expires = jiff::Timestamp::now()
            + jiff::SignedDuration::from_hours(i64::try_from(hours).unwrap_or(i64::MAX));
        Self::temporary_until(title, &expires.to_string())
    }
}

/// One role/members[/condition] binding in an IAM policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IamBinding {
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<IamCondition>,
}

impl IamBinding {
    pub fn new(role: impl Into<String>, members: Vec<String>) -> Self {
        Self {
            role: role.into(),
            members,
            condition: None,
        }
    }

    pub fn with_condition(mut self, condition: IamCondition) -> Self {
        self.condition = Some(condition);
        self
    }
}

/// IAM policy with lossless round-tripping of unknown fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IamPolicy {
    #[serde(default = "default_policy_version")]
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default)]
    pub bindings: Vec<IamBinding>,
    #[serde(default, rename = "auditConfigs")]
    pub audit_configs: Vec<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

fn default_policy_version() -> u32 {
    1
}

impl Default for IamPolicy {
    fn default() -> Self {
        Self {
            version: default_policy_version(),
            etag: None,
            bindings: Vec::new(),
            audit_configs: Vec::new(),
            extra: Map::new(),
        }
    }
}

impl IamPolicy {
    /// Ensure the policy advertises version 3.
    pub fn normalize_version(&mut self) {
        if self.version < 3 || self.bindings.iter().any(|b| b.condition.is_some()) {
            self.version = 3;
        }
    }
}

// ---------------------------------------------------------------------------
// Policy read / write
// ---------------------------------------------------------------------------

/// Read the IAM policy for `target` from the standard/env CRM v3 endpoint.
pub async fn get_iam_policy(
    client: &GcpClient,
    target: &IamScopeTarget,
) -> Result<IamPolicy, GcpApiError> {
    get_iam_policy_at(client, &crm_v3_base(), target).await
}

/// Read the IAM policy from an explicit CRM v3 base (always requests policy
/// version 3 so conditional bindings and auditConfigs are included).
pub async fn get_iam_policy_at(
    client: &GcpClient,
    base: &str,
    target: &IamScopeTarget,
) -> Result<IamPolicy, GcpApiError> {
    let url = format!(
        "{}/v3/{}:getIamPolicy",
        base.trim_end_matches('/'),
        target.resource_path()
    );
    let value = client
        .request(
            Method::POST,
            &url,
            RequestOpts {
                params: Vec::new(),
                body: Some(json!({
                    "options": { "requestedPolicyVersion": 3 }
                })),
                quota: true,
                timeout: Some(DEFAULT_READ_TIMEOUT),
            },
        )
        .await?;
    parse_json(value, "getIamPolicy")
}

/// Write `policy` for `target` using the standard/env CRM v3 endpoint.
pub async fn set_iam_policy(
    client: &GcpClient,
    target: &IamScopeTarget,
    policy: &IamPolicy,
    update_mask: Option<&str>,
) -> Result<IamPolicy, GcpApiError> {
    set_iam_policy_at(client, &crm_v3_base(), target, policy, update_mask).await
}

/// Write `policy` against an explicit CRM v3 base. Always sets version = 3.
pub async fn set_iam_policy_at(
    client: &GcpClient,
    base: &str,
    target: &IamScopeTarget,
    policy: &IamPolicy,
    update_mask: Option<&str>,
) -> Result<IamPolicy, GcpApiError> {
    let url = format!(
        "{}/v3/{}:setIamPolicy",
        base.trim_end_matches('/'),
        target.resource_path()
    );
    let mut write_policy = policy.clone();
    write_policy.version = 3;
    let mut body = json!({ "policy": write_policy });
    if let Some(mask) = update_mask
        && !mask.trim().is_empty()
    {
        body["updateMask"] = json!(mask);
    }
    let value = client
        .request(
            Method::POST,
            &url,
            RequestOpts {
                params: Vec::new(),
                body: Some(body),
                quota: true,
                timeout: Some(DEFAULT_WRITE_TIMEOUT),
            },
        )
        .await?;
    parse_json(value, "setIamPolicy")
}

/// Read-modify-write a policy with ETag-conflict retries (up to 3 retries).
pub async fn update_iam_policy_with_retry<F>(
    client: &GcpClient,
    target: &IamScopeTarget,
    mutate: F,
) -> Result<(IamPolicy, bool), GcpApiError>
where
    F: FnMut(&mut IamPolicy) -> bool,
{
    update_iam_policy_with_retry_at(client, &crm_v3_base(), target, mutate).await
}

/// Like [`update_iam_policy_with_retry`] against an explicit CRM v3 base.
pub async fn update_iam_policy_with_retry_at<F>(
    client: &GcpClient,
    base: &str,
    target: &IamScopeTarget,
    mut mutate: F,
) -> Result<(IamPolicy, bool), GcpApiError>
where
    F: FnMut(&mut IamPolicy) -> bool,
{
    let mut last_conflict: Option<GcpApiError> = None;
    for attempt in 0..MAX_WRITE_ATTEMPTS {
        let fetched = get_iam_policy_at(client, base, target).await?;
        let mut candidate = fetched.clone();
        if !mutate(&mut candidate) {
            return Ok((fetched, false));
        }
        candidate.version = 3;
        match set_iam_policy_at(client, base, target, &candidate, None).await {
            Ok(updated) => return Ok((updated, true)),
            Err(err) if err.is_etag_conflict() && attempt + 1 < MAX_WRITE_ATTEMPTS => {
                last_conflict = Some(err);
                tokio::time::sleep(conflict_delay(attempt)).await;
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_conflict.unwrap_or_else(|| GcpApiError::transport("IAM policy update conflict")))
}

// ---------------------------------------------------------------------------
// Custom roles
// ---------------------------------------------------------------------------

/// Parent of a custom role (predefined global, organization or project).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RoleParent {
    #[default]
    Predefined,
    Organization(String),
    Project(String),
}

impl RoleParent {
    pub fn organization(id: impl Into<String>) -> Self {
        Self::Organization(id.into())
    }

    pub fn project(id: impl Into<String>) -> Self {
        Self::Project(id.into())
    }

    /// Parent resource path, e.g. `organizations/123` or `projects/my-proj` (empty for predefined).
    pub fn parent_path(&self) -> String {
        match self {
            Self::Predefined => String::new(),
            Self::Organization(id) => format!("organizations/{id}"),
            Self::Project(id) => format!("projects/{id}"),
        }
    }

    pub fn display(&self) -> String {
        match self {
            Self::Predefined => "predefined".into(),
            Self::Organization(id) => format!("organization:{id}"),
            Self::Project(id) => format!("project:{id}"),
        }
    }

    /// Infer the parent from a role resource name.
    pub fn from_role_name(name: &str) -> Self {
        let mut parts = name.trim_matches('/').split('/');
        let kind = parts.next();
        let id = parts.next();
        if let (Some("organizations"), Some(id)) = (kind, id)
            && parts.next() == Some("roles")
        {
            return Self::organization(id);
        }
        if let (Some("projects"), Some(id)) = (kind, id)
            && parts.next() == Some("roles")
        {
            return Self::project(id);
        }
        Self::Predefined
    }
}

/// Requested role detail level.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RoleView {
    Basic,
    #[default]
    Full,
}

impl RoleView {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Basic => "BASIC",
            Self::Full => "FULL",
        }
    }
}

/// IAM role definition (predefined or custom).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IamRole {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub included_permissions: Vec<String>,
    #[serde(default)]
    pub stage: Option<String>,
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub deleted: bool,
}

impl IamRole {
    /// Role ID segment (last path component).
    pub fn role_id(&self) -> &str {
        self.name.rsplit('/').next().unwrap_or(&self.name)
    }

    /// True when the role name identifies a project/org custom role.
    pub fn is_custom(&self) -> bool {
        self.name.starts_with("organizations/") || self.name.starts_with("projects/")
    }
}

fn role_request_body(role: &IamRole, name: Option<&str>) -> Value {
    let mut value = serde_json::to_value(role).unwrap_or_else(|_| json!({}));
    if let Some(obj) = value.as_object_mut() {
        match name {
            Some(n) => {
                obj.insert("name".into(), json!(n));
            }
            None => {
                obj.remove("name");
            }
        }
        obj.remove("deleted");
    }
    value
}

/// List roles for `parent` (predefined global roles for [`RoleParent::Predefined`]).
pub async fn list_roles(
    client: &GcpClient,
    parent: &RoleParent,
    view: RoleView,
    show_deleted: bool,
) -> Result<Vec<IamRole>, GcpApiError> {
    list_roles_at(client, &iam_base(), parent, view, show_deleted).await
}

/// List roles against an explicit IAM base.
pub async fn list_roles_at(
    client: &GcpClient,
    base: &str,
    parent: &RoleParent,
    view: RoleView,
    show_deleted: bool,
) -> Result<Vec<IamRole>, GcpApiError> {
    let url = match parent {
        RoleParent::Predefined => format!("{}/v1/roles", base.trim_end_matches('/')),
        p => format!(
            "{}/v1/{}/roles",
            base.trim_end_matches('/'),
            p.parent_path()
        ),
    };
    let mut params: Vec<(String, String)> = vec![("view".into(), view.as_str().into())];
    if show_deleted {
        params.push(("showDeleted".into(), "true".into()));
    }
    let mut out = Vec::new();
    use futures::StreamExt;
    let mut stream = std::pin::pin!(client.iter_pages_opts(
        &url,
        "roles",
        params,
        DEFAULT_ROLE_PAGE_SIZE,
        false,
        Some(DEFAULT_READ_TIMEOUT),
    ));
    while let Some(page) = stream.next().await {
        for value in page? {
            out.push(parse_json(value, "listRoles role")?);
        }
    }
    Ok(out)
}

/// Fetch a single role by resource name.
pub async fn get_role(client: &GcpClient, role_name: &str) -> Result<IamRole, GcpApiError> {
    get_role_at(client, &iam_base(), role_name).await
}

/// Fetch a single role against an explicit IAM base.
pub async fn get_role_at(
    client: &GcpClient,
    base: &str,
    role_name: &str,
) -> Result<IamRole, GcpApiError> {
    let url = format!(
        "{}/v1/{}",
        base.trim_end_matches('/'),
        role_name.trim_matches('/')
    );
    let value = client
        .request(
            Method::GET,
            &url,
            RequestOpts {
                params: Vec::new(),
                body: None,
                quota: false,
                timeout: Some(DEFAULT_READ_TIMEOUT),
            },
        )
        .await?;
    parse_json(value, "getRole")
}

/// Create a custom role under `parent` with the given `role_id`.
pub async fn create_custom_role(
    client: &GcpClient,
    parent: &RoleParent,
    role_id: &str,
    role: &IamRole,
) -> Result<IamRole, GcpApiError> {
    create_custom_role_at(client, &iam_base(), parent, role_id, role).await
}

/// Create a custom role against an explicit IAM base.
pub async fn create_custom_role_at(
    client: &GcpClient,
    base: &str,
    parent: &RoleParent,
    role_id: &str,
    role: &IamRole,
) -> Result<IamRole, GcpApiError> {
    let url = format!(
        "{}/v1/{}/roles",
        base.trim_end_matches('/'),
        parent.parent_path()
    );
    let body = json!({
        "roleId": role_id,
        "role": role_request_body(role, None),
    });
    let value = client
        .request(
            Method::POST,
            &url,
            RequestOpts {
                params: Vec::new(),
                body: Some(body),
                quota: false,
                timeout: Some(DEFAULT_WRITE_TIMEOUT),
            },
        )
        .await?;
    parse_json(value, "createRole")
}

/// Alias for [`create_custom_role`].
pub async fn create_role(
    client: &GcpClient,
    parent: &RoleParent,
    role_id: &str,
    role: &IamRole,
) -> Result<IamRole, GcpApiError> {
    create_custom_role(client, parent, role_id, role).await
}

/// Patch a custom role (full role body with etag; updateMask required).
pub async fn patch_custom_role(
    client: &GcpClient,
    role_name: &str,
    role: &IamRole,
    update_mask: &str,
) -> Result<IamRole, GcpApiError> {
    patch_custom_role_at(client, &iam_base(), role_name, role, update_mask).await
}

/// Patch a custom role against an explicit IAM base.
pub async fn patch_custom_role_at(
    client: &GcpClient,
    base: &str,
    role_name: &str,
    role: &IamRole,
    update_mask: &str,
) -> Result<IamRole, GcpApiError> {
    let clean = role_name.trim_matches('/');
    let url = format!("{}/v1/{}", base.trim_end_matches('/'), clean);
    let mut params = Vec::new();
    if !update_mask.trim().is_empty() {
        params.push(("updateMask".into(), update_mask.to_string()));
    }
    let body = role_request_body(role, Some(clean));
    let value = client
        .request(
            Method::PATCH,
            &url,
            RequestOpts {
                params,
                body: Some(body),
                quota: false,
                timeout: Some(DEFAULT_WRITE_TIMEOUT),
            },
        )
        .await?;
    parse_json(value, "patchRole")
}

/// Alias for [`patch_custom_role`].
pub async fn patch_role(
    client: &GcpClient,
    role_name: &str,
    role: &IamRole,
    update_mask: &str,
) -> Result<IamRole, GcpApiError> {
    patch_custom_role(client, role_name, role, update_mask).await
}

const DEFAULT_ROLE_UPDATE_MASK: &str = "title,description,includedPermissions,stage";

/// Read-modify-write a custom role with ETag-conflict retries (up to 3 retries).
pub async fn update_custom_role_with_retry<F>(
    client: &GcpClient,
    role_name: &str,
    mutate: F,
) -> Result<(IamRole, bool), GcpApiError>
where
    F: FnMut(&mut IamRole) -> bool,
{
    update_custom_role_with_retry_at(client, &iam_base(), role_name, mutate).await
}

/// Like [`update_custom_role_with_retry`] against an explicit IAM base.
pub async fn update_custom_role_with_retry_at<F>(
    client: &GcpClient,
    base: &str,
    role_name: &str,
    mut mutate: F,
) -> Result<(IamRole, bool), GcpApiError>
where
    F: FnMut(&mut IamRole) -> bool,
{
    let clean = role_name.trim_matches('/');
    let mut last_conflict: Option<GcpApiError> = None;
    for attempt in 0..MAX_WRITE_ATTEMPTS {
        let fetched = get_role_at(client, base, clean).await?;
        let mut candidate = fetched.clone();
        if !mutate(&mut candidate) {
            return Ok((fetched, false));
        }
        if candidate.name.is_empty() {
            candidate.name = clean.to_string();
        }
        match patch_custom_role_at(client, base, clean, &candidate, DEFAULT_ROLE_UPDATE_MASK).await
        {
            Ok(updated) => return Ok((updated, true)),
            Err(err) if err.is_etag_conflict() && attempt + 1 < MAX_WRITE_ATTEMPTS => {
                last_conflict = Some(err);
                tokio::time::sleep(conflict_delay(attempt)).await;
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_conflict.unwrap_or_else(|| GcpApiError::transport("IAM role update conflict")))
}

/// Soft-delete a custom role (optional ETag precondition).
pub async fn delete_custom_role(
    client: &GcpClient,
    role_name: &str,
    etag: Option<&str>,
) -> Result<IamRole, GcpApiError> {
    delete_custom_role_at(client, &iam_base(), role_name, etag).await
}

/// Soft-delete a custom role against an explicit IAM base.
pub async fn delete_custom_role_at(
    client: &GcpClient,
    base: &str,
    role_name: &str,
    etag: Option<&str>,
) -> Result<IamRole, GcpApiError> {
    let clean = role_name.trim_matches('/');
    let url = format!("{}/v1/{}", base.trim_end_matches('/'), clean);
    let mut params = Vec::new();
    if let Some(etag) = etag
        && !etag.is_empty()
    {
        params.push(("etag".into(), etag.to_string()));
    }
    let value = client
        .request(
            Method::DELETE,
            &url,
            RequestOpts {
                params,
                body: None,
                quota: false,
                timeout: Some(DEFAULT_WRITE_TIMEOUT),
            },
        )
        .await?;
    parse_json(value, "deleteRole")
}

/// Undelete a soft-deleted custom role (optional ETag precondition).
pub async fn undelete_custom_role(
    client: &GcpClient,
    role_name: &str,
    etag: Option<&str>,
) -> Result<IamRole, GcpApiError> {
    undelete_custom_role_at(client, &iam_base(), role_name, etag).await
}

/// Undelete a soft-deleted custom role against an explicit IAM base.
pub async fn undelete_custom_role_at(
    client: &GcpClient,
    base: &str,
    role_name: &str,
    etag: Option<&str>,
) -> Result<IamRole, GcpApiError> {
    let clean = role_name.trim_matches('/');
    let url = format!("{}/v1/{}:undelete", base.trim_end_matches('/'), clean);
    let body = match etag.filter(|e| !e.is_empty()) {
        Some(etag) => json!({ "etag": etag }),
        None => json!({}),
    };
    let value = client
        .request(
            Method::POST,
            &url,
            RequestOpts {
                params: Vec::new(),
                body: Some(body),
                quota: false,
                timeout: Some(DEFAULT_WRITE_TIMEOUT),
            },
        )
        .await?;
    parse_json(value, "undeleteRole")
}

/// One permission testable on a resource (queryTestablePermissions).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestablePermission {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub stage: String,
    #[serde(default)]
    pub custom_roles_support_level: String,
    #[serde(default)]
    pub api_disabled: bool,
}

/// Query the permissions testable on a resource (paginated across nextPageToken).
pub async fn query_testable_permissions(
    client: &GcpClient,
    full_resource_name: &str,
) -> Result<Vec<TestablePermission>, GcpApiError> {
    query_testable_permissions_at(client, &iam_base(), full_resource_name).await
}

/// Query testable permissions against an explicit IAM base.
pub async fn query_testable_permissions_at(
    client: &GcpClient,
    base: &str,
    full_resource_name: &str,
) -> Result<Vec<TestablePermission>, GcpApiError> {
    let url = format!(
        "{}/v1/permissions:queryTestablePermissions",
        base.trim_end_matches('/')
    );
    let mut out = Vec::new();
    let mut page_token: Option<String> = None;
    for _ in 0..200 {
        let mut body = json!({
            "fullResourceName": full_resource_name,
            "pageSize": DEFAULT_TESTABLE_PERMISSION_PAGE_SIZE,
        });
        if let Some(token) = &page_token {
            body["pageToken"] = json!(token);
        }
        let value = client
            .request(
                Method::POST,
                &url,
                RequestOpts {
                    params: Vec::new(),
                    body: Some(body),
                    quota: false,
                    timeout: Some(DEFAULT_READ_TIMEOUT),
                },
            )
            .await?;
        let permissions = value
            .get("permissions")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for permission in permissions {
            out.push(parse_json(
                permission,
                "queryTestablePermissions permission",
            )?);
        }
        match value
            .get("nextPageToken")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
        {
            Some(token) => page_token = Some(token.to_string()),
            None => break,
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Service accounts & keys
// ---------------------------------------------------------------------------

/// IAM service account resource.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceAccount {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub project_id: String,
    #[serde(default)]
    pub unique_id: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub disabled: bool,
}

/// Service account key metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceAccountKey {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub key_type: String,
    #[serde(default)]
    pub key_algorithm: String,
    #[serde(default)]
    pub valid_after_time: Option<String>,
    #[serde(default)]
    pub valid_before_time: Option<String>,
    #[serde(default)]
    pub key_origin: String,
    #[serde(default)]
    pub disabled: bool,
}

/// List service accounts in a project.
pub async fn list_service_accounts(
    client: &GcpClient,
    project: &str,
) -> Result<Vec<ServiceAccount>, GcpApiError> {
    list_service_accounts_at(client, &iam_base(), project).await
}

/// List service accounts in a project against an explicit IAM base.
pub async fn list_service_accounts_at(
    client: &GcpClient,
    base: &str,
    project: &str,
) -> Result<Vec<ServiceAccount>, GcpApiError> {
    let project = project
        .trim()
        .strip_prefix("projects/")
        .unwrap_or(project.trim());
    let url = format!(
        "{}/v1/projects/{}/serviceAccounts",
        base.trim_end_matches('/'),
        project
    );
    let mut out = Vec::new();
    use futures::StreamExt;
    let mut stream = std::pin::pin!(client.iter_pages_opts(
        &url,
        "accounts",
        Vec::new(),
        DEFAULT_SA_PAGE_SIZE,
        false,
        Some(DEFAULT_READ_TIMEOUT),
    ));
    while let Some(page) = stream.next().await {
        for value in page? {
            out.push(parse_json(value, "listServiceAccounts account")?);
        }
    }
    Ok(out)
}

/// List keys for a service account.
pub async fn list_service_account_keys(
    client: &GcpClient,
    sa_name: &str,
    key_types: &[&str],
) -> Result<Vec<ServiceAccountKey>, GcpApiError> {
    list_service_account_keys_at(client, &iam_base(), sa_name, key_types).await
}

/// List keys for a service account against an explicit IAM base.
pub async fn list_service_account_keys_at(
    client: &GcpClient,
    base: &str,
    sa_name: &str,
    key_types: &[&str],
) -> Result<Vec<ServiceAccountKey>, GcpApiError> {
    let name = sa_name.trim_matches('/');
    let url = format!("{}/v1/{}/keys", base.trim_end_matches('/'), name);
    let params: Vec<(String, String)> = key_types
        .iter()
        .map(|k| ("keyTypes".to_string(), (*k).to_string()))
        .collect();
    let value = client
        .request(
            Method::GET,
            &url,
            RequestOpts {
                params,
                body: None,
                quota: false,
                timeout: Some(DEFAULT_READ_TIMEOUT),
            },
        )
        .await?;
    let keys = value
        .get("keys")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    keys.into_iter()
        .map(|key| parse_json(key, "listServiceAccountKeys key"))
        .collect()
}
