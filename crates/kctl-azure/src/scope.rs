//! Azure Management Group / Subscription scope resolver -> CloudScopeTree.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use kctl_cloud::{
    AccountNode, CloudError, CloudHierarchyNode, CloudNodeKind, CloudProvider, CloudScopeQuery,
    CloudScopeTree, CloudScopeWarning, FleetScope, ScopeRoot,
};
use serde::Deserialize;
use serde_json::Value;

use crate::client::AzureClient;

const MG_API_VERSION: &str = "2020-05-01";
const SUB_API_VERSION: &str = "2022-12-01";

/// Options for Azure scope resolution.
#[derive(Debug, Clone, Default)]
pub struct AzureScopeOptions {
    /// Subscription IDs excluded from fleet scans.
    pub exclude_subscriptions: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct DescendantItem {
    #[serde(default)]
    name: String,
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    properties: DescendantProps,
}

#[derive(Debug, Default, Deserialize)]
struct DescendantProps {
    #[serde(rename = "displayName", default)]
    display_name: String,
    #[serde(default)]
    parent: Option<ParentRef>,
}

#[derive(Debug, Deserialize)]
struct ParentRef {
    #[serde(default)]
    id: String,
}

#[derive(Debug, Deserialize)]
struct SubscriptionItem {
    #[serde(rename = "subscriptionId")]
    subscription_id: String,
    #[serde(rename = "displayName", default)]
    display_name: String,
    #[serde(default)]
    state: String,
}

/// Resolve an Azure CloudScopeQuery into a CloudScopeTree.
pub async fn resolve_azure_scope(
    client: &AzureClient,
    query: &CloudScopeQuery,
    opts: &AzureScopeOptions,
) -> Result<CloudScopeTree, CloudError> {
    let excluded: HashSet<&str> = opts
        .exclude_subscriptions
        .iter()
        .map(String::as_str)
        .collect();
    let mut tree = CloudScopeTree {
        provider: Some(CloudProvider::Azure),
        ..CloudScopeTree::default()
    };
    let mut seen_subs = BTreeSet::new();

    if query.roots.is_empty() && query.accessible {
        let subs: Vec<SubscriptionItem> = client
            .get_all_pages("/subscriptions", SUB_API_VERSION)
            .await?;
        for s in subs {
            if !s.state.is_empty() && !s.state.eq_ignore_ascii_case("Enabled") {
                continue;
            }
            if excluded.contains(s.subscription_id.as_str()) {
                continue;
            }
            if seen_subs.insert(s.subscription_id.clone()) {
                let name = if s.display_name.is_empty() {
                    s.subscription_id.clone()
                } else {
                    s.display_name.clone()
                };
                tree.accounts.push(AccountNode {
                    id: s.subscription_id.clone(),
                    aliases: vec![],
                    display_name: name.clone(),
                    ancestry_path: vec!["subscriptions".into()],
                    ancestry_ids: vec!["subscriptions".into()],
                    tags: BTreeMap::new(),
                    inferred_mode: None,
                    status: s.state,
                    provider_data: Value::Null,
                });
                tree.roots.push(CloudHierarchyNode {
                    kind: CloudNodeKind::Unit,
                    id: s.subscription_id.clone(),
                    display_name: name,
                    children: Vec::new(),
                });
                tree.fleet_roots.push(FleetScope {
                    path: format!("sub/{}", s.subscription_id),
                    region: None,
                });
            }
        }
        return Ok(tree);
    }

    for root in &query.roots {
        match root {
            ScopeRoot::Unit(sub_id) => {
                if excluded.contains(sub_id.as_str()) {
                    continue;
                }
                if seen_subs.insert(sub_id.clone()) {
                    tree.accounts.push(AccountNode {
                        id: sub_id.clone(),
                        aliases: vec![],
                        display_name: sub_id.clone(),
                        ancestry_path: Vec::new(),
                        ancestry_ids: Vec::new(),
                        tags: BTreeMap::new(),
                        inferred_mode: None,
                        status: "Enabled".into(),
                        provider_data: Value::Null,
                    });
                    tree.roots.push(CloudHierarchyNode {
                        kind: CloudNodeKind::Unit,
                        id: sub_id.clone(),
                        display_name: sub_id.clone(),
                        children: Vec::new(),
                    });
                    tree.fleet_roots.push(FleetScope {
                        path: format!("sub/{sub_id}"),
                        region: None,
                    });
                }
            }
            ScopeRoot::Root(mg_id) | ScopeRoot::Group(mg_id) => {
                resolve_mg_into(client, mg_id, &excluded, &mut seen_subs, &mut tree).await?;
            }
        }
    }

    Ok(tree)
}

async fn resolve_mg_into(
    client: &AzureClient,
    mg_id: &str,
    excluded: &HashSet<&str>,
    seen_subs: &mut BTreeSet<String>,
    tree: &mut CloudScopeTree,
) -> Result<(), CloudError> {
    let path = format!("/providers/Microsoft.Management/managementGroups/{mg_id}/descendants");
    let items: Vec<DescendantItem> = match client.get_all_pages(&path, MG_API_VERSION).await {
        Ok(list) => list,
        Err(e) if e.is_permission_denied() || e.is_not_found() => {
            tree.warnings.push(CloudScopeWarning {
                scope: format!("mg/{mg_id}"),
                message: format!(
                    "Management Group descendants denied/unavailable: {}",
                    e.message
                ),
            });
            return Ok(());
        }
        Err(e) => return Err(e),
    };

    let mut parent_map: HashMap<String, Vec<CloudHierarchyNode>> = HashMap::new();
    for item in &items {
        let is_sub = item.kind.eq_ignore_ascii_case("/subscriptions")
            || item
                .kind
                .eq_ignore_ascii_case("Microsoft.Management/managementGroups/subscriptions");
        if is_sub && excluded.contains(item.name.as_str()) {
            continue;
        }
        let parent_id = item
            .properties
            .parent
            .as_ref()
            .and_then(|p| p.id.rsplit('/').next())
            .unwrap_or(mg_id)
            .to_string();
        let display = if item.properties.display_name.is_empty() {
            item.name.clone()
        } else {
            item.properties.display_name.clone()
        };
        let kind = if is_sub {
            CloudNodeKind::Unit
        } else {
            CloudNodeKind::Group
        };
        if is_sub && seen_subs.insert(item.name.clone()) {
            tree.accounts.push(AccountNode {
                id: item.name.clone(),
                aliases: vec![],
                display_name: display.clone(),
                ancestry_path: vec![mg_id.to_string(), parent_id.clone()],
                ancestry_ids: vec![mg_id.to_string(), parent_id.clone()],
                tags: BTreeMap::new(),
                inferred_mode: None,
                status: "Enabled".into(),
                provider_data: Value::Null,
            });
        }
        parent_map
            .entry(parent_id)
            .or_default()
            .push(CloudHierarchyNode {
                kind,
                id: item.name.clone(),
                display_name: display,
                children: Vec::new(),
            });
    }

    fn build_children(
        parent_id: &str,
        map: &mut HashMap<String, Vec<CloudHierarchyNode>>,
    ) -> Vec<CloudHierarchyNode> {
        let mut kids = map.remove(parent_id).unwrap_or_default();
        for kid in &mut kids {
            if kid.kind != CloudNodeKind::Unit {
                kid.children = build_children(&kid.id, map);
            }
        }
        kids
    }

    tree.roots.push(CloudHierarchyNode {
        kind: CloudNodeKind::Management,
        id: mg_id.to_string(),
        display_name: mg_id.to_string(),
        children: build_children(mg_id, &mut parent_map),
    });
    tree.fleet_roots.push(FleetScope {
        path: format!("mg/{mg_id}"),
        region: None,
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AzureTokenProvider;
    use kctl_cloud::http_pool::{HttpPoolOptions, build_http_client};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn resolves_mg_descendants_tree_and_excludes_sub() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(
                "/providers/Microsoft.Management/managementGroups/mg-root/descendants",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": [
                    {
                        "name": "mg-prod",
                        "type": "Microsoft.Management/managementGroups",
                        "properties": {
                            "displayName": "Production",
                            "parent": { "id": "/providers/Microsoft.Management/managementGroups/mg-root" }
                        }
                    },
                    {
                        "name": "sub-1",
                        "type": "/subscriptions",
                        "properties": {
                            "displayName": "Prod App",
                            "parent": { "id": "/providers/Microsoft.Management/managementGroups/mg-prod" }
                        }
                    },
                    {
                        "name": "sub-excluded",
                        "type": "/subscriptions",
                        "properties": {
                            "displayName": "Excluded",
                            "parent": { "id": "/providers/Microsoft.Management/managementGroups/mg-prod" }
                        }
                    }
                ]
            })))
            .mount(&server)
            .await;

        let http = build_http_client(CloudProvider::Azure, &HttpPoolOptions::default())
            .await
            .unwrap();
        let client = AzureClient::with_endpoint(
            http.clone(),
            AzureTokenProvider::static_token(http, "tok"),
            server.uri(),
            None,
        );

        let query = CloudScopeQuery {
            provider: Some(CloudProvider::Azure),
            roots: vec![ScopeRoot::Root("mg-root".into())],
            ..Default::default()
        };
        let tree = resolve_azure_scope(
            &client,
            &query,
            &AzureScopeOptions {
                exclude_subscriptions: vec!["sub-excluded".into()],
            },
        )
        .await
        .unwrap();

        assert_eq!(tree.accounts.len(), 1);
        assert_eq!(tree.accounts[0].id, "sub-1");
        assert_eq!(tree.roots.len(), 1);
        assert_eq!(tree.roots[0].children[0].id, "mg-prod");
        assert_eq!(tree.roots[0].children[0].children[0].id, "sub-1");
    }

    #[tokio::test]
    async fn denied_mg_returns_warning_instead_of_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(
                "/providers/Microsoft.Management/managementGroups/mg-denied/descendants",
            ))
            .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "error": { "code": "AuthorizationFailed", "message": "denied" }
            })))
            .mount(&server)
            .await;

        let http = build_http_client(CloudProvider::Azure, &HttpPoolOptions::default())
            .await
            .unwrap();
        let client = AzureClient::with_endpoint(
            http.clone(),
            AzureTokenProvider::static_token(http, "tok"),
            server.uri(),
            None,
        );

        let query = CloudScopeQuery {
            provider: Some(CloudProvider::Azure),
            roots: vec![ScopeRoot::Root("mg-denied".into())],
            ..Default::default()
        };
        let tree = resolve_azure_scope(&client, &query, &AzureScopeOptions::default())
            .await
            .unwrap();

        assert!(tree.accounts.is_empty());
        assert_eq!(tree.warnings.len(), 1);
    }
}
