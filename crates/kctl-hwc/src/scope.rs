//! Huawei Cloud Domain -> Enterprise Projects (EPS) + IAM Projects (region -> project_id) scope resolver.

use std::collections::{BTreeMap, BTreeSet};

use kctl_cloud::{
    AccountNode, CloudError, CloudHierarchyNode, CloudNodeKind, CloudProvider, CloudScopeQuery,
    CloudScopeTree, CloudScopeWarning, FleetScope, ScopeRoot,
};
use serde::Deserialize;
use serde_json::Value;

use crate::client::HwcClient;

/// Options for Huawei Cloud scope resolution.
#[derive(Debug, Clone, Default)]
pub struct HwcScopeOptions {
    /// IAM Domain ID (used for Config RMS fleet root).
    pub domain_id: Option<String>,
    /// Default Enterprise Project ID ("0" = default).
    pub default_enterprise_project: Option<String>,
}

#[derive(Deserialize)]
struct EpsListResponse {
    #[serde(default)]
    enterprise_projects: Vec<EpsItem>,
}

#[derive(Deserialize)]
struct EpsItem {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    status: i32,
}

#[derive(Deserialize)]
struct IamProjectsResponse {
    #[serde(default)]
    projects: Vec<IamProjectItem>,
}

#[derive(Deserialize)]
struct IamProjectItem {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    enabled: bool,
}

/// Populate the client's region -> iam_project_id cache via GET /v3/auth/projects.
pub async fn load_iam_region_projects(
    client: &HwcClient,
) -> Result<Vec<(String, String)>, CloudError> {
    let resp: IamProjectsResponse = client
        .get_json("iam", None, "/v3/auth/projects", &[])
        .await?;
    let mut pairs = Vec::new();
    for p in resp.projects {
        if !p.enabled && !p.id.is_empty() {
            continue;
        }
        if !p.name.is_empty() && !p.id.is_empty() {
            client.set_region_project(&p.name, &p.id).await;
            pairs.push((p.name, p.id));
        }
    }
    Ok(pairs)
}

/// Resolve a Huawei Cloud scope query (Domain / Enterprise Projects / IAM Projects) into CloudScopeTree.
pub async fn resolve_hwc_scope(
    client: &HwcClient,
    query: &CloudScopeQuery,
    opts: &HwcScopeOptions,
) -> Result<CloudScopeTree, CloudError> {
    let mut tree = CloudScopeTree {
        provider: Some(CloudProvider::Hwc),
        ..CloudScopeTree::default()
    };

    // Best-effort populate region -> IAM project_id cache (non-fatal warning if denied).
    let iam_projects = match load_iam_region_projects(client).await {
        Ok(list) => list,
        Err(e) if e.is_permission_denied() => {
            tree.warnings.push(CloudScopeWarning {
                scope: "hwc:iam/projects".into(),
                message: format!("IAM project listing denied: {}", e.message),
            });
            Vec::new()
        }
        Err(e) => return Err(e),
    };

    let mut seen = BTreeSet::new();
    let domain_id = opts.domain_id.clone().or_else(|| {
        query.roots.iter().find_map(|r| match r {
            ScopeRoot::Root(id) => Some(id.clone()),
            _ => None,
        })
    });

    if let Some(dom) = &domain_id {
        tree.fleet_roots.push(FleetScope {
            path: dom.clone(),
            region: None,
        });
    }

    // Explicit unit or group roots (Enterprise Project IDs or IAM Project IDs).
    let explicit_eps: Vec<String> = query
        .roots
        .iter()
        .filter_map(|r| match r {
            ScopeRoot::Group(id) | ScopeRoot::Unit(id) => Some(id.clone()),
            ScopeRoot::Root(_) => None,
        })
        .collect();

    if !explicit_eps.is_empty() {
        for ep in explicit_eps {
            if seen.insert(ep.clone()) {
                tree.accounts.push(AccountNode {
                    id: ep.clone(),
                    aliases: vec![],
                    display_name: ep.clone(),
                    ancestry_path: domain_id.clone().into_iter().collect(),
                    ancestry_ids: domain_id.clone().into_iter().collect(),
                    tags: BTreeMap::new(),
                    inferred_mode: None,
                    status: "ACTIVE".into(),
                    provider_data: Value::Null,
                });
                tree.roots.push(CloudHierarchyNode {
                    kind: CloudNodeKind::Group,
                    id: ep.clone(),
                    display_name: ep,
                    children: Vec::new(),
                });
            }
        }
        return Ok(tree);
    }

    // Otherwise discover Enterprise Projects via EPS API (non-fatal fallback to IAM projects / default "0").
    match client
        .get_json::<EpsListResponse>("eps", None, "/v1.0/enterprise-projects", &[])
        .await
    {
        Ok(resp) => {
            let mut ep_nodes = Vec::new();
            for ep in resp.enterprise_projects {
                if ep.status != 1 && ep.status != 0 {
                    continue;
                }
                if seen.insert(ep.id.clone()) {
                    let display = if ep.name.is_empty() {
                        ep.id.clone()
                    } else {
                        ep.name.clone()
                    };
                    tree.accounts.push(AccountNode {
                        id: ep.id.clone(),
                        aliases: vec![],
                        display_name: display.clone(),
                        ancestry_path: domain_id.clone().into_iter().collect(),
                        ancestry_ids: domain_id.clone().into_iter().collect(),
                        tags: BTreeMap::new(),
                        inferred_mode: None,
                        status: "ACTIVE".into(),
                        provider_data: Value::Null,
                    });
                    ep_nodes.push(CloudHierarchyNode {
                        kind: CloudNodeKind::Group,
                        id: ep.id,
                        display_name: display,
                        children: Vec::new(),
                    });
                }
            }
            if let Some(dom) = domain_id {
                tree.roots.push(CloudHierarchyNode {
                    kind: CloudNodeKind::Management,
                    id: dom.clone(),
                    display_name: dom,
                    children: ep_nodes,
                });
            } else {
                tree.roots = ep_nodes;
            }
        }
        Err(e) if e.is_permission_denied() || e.is_not_found() => {
            tree.warnings.push(CloudScopeWarning {
                scope: "hwc:eps".into(),
                message: format!("Enterprise Projects listing unavailable: {}", e.message),
            });
            let fallback_ep = opts
                .default_enterprise_project
                .clone()
                .unwrap_or_else(|| "0".into());
            tree.accounts.push(AccountNode {
                id: fallback_ep.clone(),
                aliases: iam_projects.into_iter().map(|(_, id)| id).collect(),
                display_name: "default".into(),
                ancestry_path: vec![],
                ancestry_ids: vec![],
                tags: BTreeMap::new(),
                inferred_mode: None,
                status: "ACTIVE".into(),
                provider_data: Value::Null,
            });
        }
        Err(e) => return Err(e),
    }

    Ok(tree)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{HwcAuthMode, HwcAuthProvider};
    use kctl_cloud::http_pool::{HttpPoolOptions, build_http_client};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn resolves_domain_eps_and_caches_iam_region_projects() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v3/auth/projects"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "projects": [
                    { "id": "proj-sg-1", "name": "ap-southeast-3", "enabled": true }
                ]
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v1.0/enterprise-projects"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "enterprise_projects": [
                    { "id": "0", "name": "default", "status": 1 },
                    { "id": "ep-prod", "name": "production", "status": 1 }
                ]
            })))
            .mount(&server)
            .await;

        let http = build_http_client(CloudProvider::Hwc, &HttpPoolOptions::default())
            .await
            .unwrap();
        let auth = HwcAuthProvider::new(
            http.clone(),
            HwcAuthMode::Token {
                token: "tok".into(),
            },
        );
        let client = HwcClient::with_endpoint(http, auth, server.uri(), None);

        let tree = resolve_hwc_scope(
            &client,
            &CloudScopeQuery {
                provider: Some(CloudProvider::Hwc),
                roots: vec![ScopeRoot::Root("dom-123".into())],
                ..Default::default()
            },
            &HwcScopeOptions::default(),
        )
        .await
        .unwrap();

        assert_eq!(tree.accounts.len(), 2);
        assert_eq!(tree.fleet_roots[0].path, "dom-123");
        assert_eq!(
            client
                .project_id_for_region("ap-southeast-3")
                .await
                .as_deref(),
            Some("proj-sg-1")
        );
    }
}
