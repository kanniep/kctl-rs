//! AWS Organizations recursive `Org -> OU -> Account` scope resolver.
//!
//! Calls `AmazonOrganizationsV20161128.{ListRoots, ListOrganizationalUnitsForParent,
//! ListAccountsForParent, DescribeAccount}`. Denied OUs surface as non-fatal
//! [CloudScopeWarning]s so sibling OUs and accounts always complete.

use std::collections::{BTreeMap, BTreeSet};

use kctl_cloud::{
    AccountNode, CloudError, CloudHierarchyNode, CloudNodeKind, CloudProvider, CloudScopeQuery,
    CloudScopeTree, CloudScopeWarning, FleetScope, ScopeRoot,
};
use serde_json::{Value, json};

use crate::client::AwsClient;

/// Options controlling AWS scope resolution.
#[derive(Debug, Clone, Default)]
pub struct AwsScopeOptions {
    /// Region hosting the Resource Explorer 2 Organization Aggregator Index.
    pub aggregator_region: Option<String>,
}

/// Resolve an AWS [CloudScopeQuery] into a [CloudScopeTree].
pub async fn resolve_aws_scope(
    client: &AwsClient,
    query: &CloudScopeQuery,
    opts: &AwsScopeOptions,
) -> Result<CloudScopeTree, CloudError> {
    let mut tree = CloudScopeTree {
        provider: Some(CloudProvider::Aws),
        ..CloudScopeTree::default()
    };
    let mut seen_accounts = BTreeSet::new();

    if query.roots.is_empty() && query.accessible {
        // Discover from Organization root(s).
        let roots = list_org_roots(client).await?;
        for (root_id, root_name) in roots {
            let mut node = CloudHierarchyNode {
                kind: CloudNodeKind::Management,
                id: root_id.clone(),
                display_name: root_name.clone(),
                children: Vec::new(),
            };
            walk_parent(
                client,
                &root_id,
                &[root_name],
                std::slice::from_ref(&root_id),
                query.recursive,
                &mut node.children,
                &mut tree.accounts,
                &mut seen_accounts,
                &mut tree.warnings,
            )
            .await;
            tree.fleet_roots.push(FleetScope {
                path: root_id,
                region: opts.aggregator_region.clone(),
            });
            tree.roots.push(node);
        }
        return Ok(tree);
    }

    for root in &query.roots {
        match root {
            ScopeRoot::Root(org_or_root_id) => {
                // If caller passed "o-...", resolve its r-* root IDs via ListRoots.
                let parent_ids = if org_or_root_id.starts_with("o-") {
                    match list_org_roots(client).await {
                        Ok(list) if !list.is_empty() => list,
                        Ok(_) => vec![(org_or_root_id.clone(), org_or_root_id.clone())],
                        Err(e) => {
                            tree.warnings.push(CloudScopeWarning {
                                scope: org_or_root_id.clone(),
                                message: e.to_string(),
                            });
                            continue;
                        }
                    }
                } else {
                    vec![(org_or_root_id.clone(), org_or_root_id.clone())]
                };

                for (pid, pname) in parent_ids {
                    let mut node = CloudHierarchyNode {
                        kind: CloudNodeKind::Management,
                        id: pid.clone(),
                        display_name: pname.clone(),
                        children: Vec::new(),
                    };
                    walk_parent(
                        client,
                        &pid,
                        &[pname],
                        std::slice::from_ref(&pid),
                        true,
                        &mut node.children,
                        &mut tree.accounts,
                        &mut seen_accounts,
                        &mut tree.warnings,
                    )
                    .await;
                    tree.fleet_roots.push(FleetScope {
                        path: pid,
                        region: opts.aggregator_region.clone(),
                    });
                    tree.roots.push(node);
                }
            }
            ScopeRoot::Group(ou_id) => {
                let mut node = CloudHierarchyNode {
                    kind: CloudNodeKind::Group,
                    id: ou_id.clone(),
                    display_name: ou_id.clone(),
                    children: Vec::new(),
                };
                walk_parent(
                    client,
                    ou_id,
                    std::slice::from_ref(ou_id),
                    std::slice::from_ref(ou_id),
                    query.recursive,
                    &mut node.children,
                    &mut tree.accounts,
                    &mut seen_accounts,
                    &mut tree.warnings,
                )
                .await;
                tree.fleet_roots.push(FleetScope {
                    path: ou_id.clone(),
                    region: opts.aggregator_region.clone(),
                });
                tree.roots.push(node);
            }
            ScopeRoot::Unit(acct_id) => {
                if seen_accounts.insert(acct_id.clone()) {
                    tree.accounts.push(AccountNode {
                        id: acct_id.clone(),
                        aliases: vec![],
                        display_name: acct_id.clone(),
                        ancestry_path: vec![],
                        ancestry_ids: vec![],
                        tags: BTreeMap::new(),
                        inferred_mode: query.env_mode.clone(),
                        status: "ACTIVE".into(),
                        provider_data: Value::Null,
                    });
                    tree.roots.push(CloudHierarchyNode {
                        kind: CloudNodeKind::Unit,
                        id: acct_id.clone(),
                        display_name: acct_id.clone(),
                        children: vec![],
                    });
                    tree.fleet_roots.push(FleetScope {
                        path: acct_id.clone(),
                        region: opts.aggregator_region.clone(),
                    });
                }
            }
        }
    }

    Ok(tree)
}

async fn list_org_roots(client: &AwsClient) -> Result<Vec<(String, String)>, CloudError> {
    let mut out = Vec::new();
    let mut next_token: Option<String> = None;
    loop {
        let mut body = json!({});
        if let Some(tok) = &next_token {
            body["NextToken"] = json!(tok);
        }
        let resp = client
            .aws_json(
                "organizations",
                "us-east-1",
                "AmazonOrganizationsV20161128.ListRoots",
                &body,
                None,
            )
            .await?;
        if let Some(arr) = resp.get("Roots").and_then(Value::as_array) {
            for r in arr {
                if let Some(id) = r.get("Id").and_then(Value::as_str) {
                    let name = r
                        .get("Name")
                        .and_then(Value::as_str)
                        .unwrap_or(id)
                        .to_string();
                    out.push((id.to_string(), name));
                }
            }
        }
        next_token = resp
            .get("NextToken")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        if next_token.is_none() {
            break;
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn walk_parent<'a>(
    client: &'a AwsClient,
    parent_id: &'a str,
    ancestry_path: &'a [String],
    ancestry_ids: &'a [String],
    recursive: bool,
    children_out: &'a mut Vec<CloudHierarchyNode>,
    accounts_out: &'a mut Vec<AccountNode>,
    seen_accounts: &'a mut BTreeSet<String>,
    warnings: &'a mut Vec<CloudScopeWarning>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
    Box::pin(async move {
        // 1. Direct child accounts
        match list_accounts_for_parent(client, parent_id).await {
            Ok(accts) => {
                for acct in accts {
                    if acct.status != "ACTIVE" {
                        continue;
                    }
                    children_out.push(CloudHierarchyNode {
                        kind: CloudNodeKind::Unit,
                        id: acct.id.clone(),
                        display_name: acct.display_name.clone(),
                        children: vec![],
                    });
                    if seen_accounts.insert(acct.id.clone()) {
                        accounts_out.push(AccountNode {
                            ancestry_path: ancestry_path.to_vec(),
                            ancestry_ids: ancestry_ids.to_vec(),
                            ..acct
                        });
                    }
                }
            }
            Err(e) => warnings.push(CloudScopeWarning {
                scope: parent_id.to_string(),
                message: e.to_string(),
            }),
        }

        if !recursive {
            return;
        }

        // 2. Child OUs
        match list_ous_for_parent(client, parent_id).await {
            Ok(ous) => {
                for (ou_id, ou_name) in ous {
                    let mut ou_node = CloudHierarchyNode {
                        kind: CloudNodeKind::Group,
                        id: ou_id.clone(),
                        display_name: ou_name.clone(),
                        children: Vec::new(),
                    };
                    let mut next_path = ancestry_path.to_vec();
                    next_path.push(ou_name);
                    let mut next_ids = ancestry_ids.to_vec();
                    next_ids.push(ou_id.clone());
                    walk_parent(
                        client,
                        &ou_id,
                        &next_path,
                        &next_ids,
                        true,
                        &mut ou_node.children,
                        accounts_out,
                        seen_accounts,
                        warnings,
                    )
                    .await;
                    children_out.push(ou_node);
                }
            }
            Err(e) => warnings.push(CloudScopeWarning {
                scope: parent_id.to_string(),
                message: e.to_string(),
            }),
        }
    })
}

async fn list_accounts_for_parent(
    client: &AwsClient,
    parent_id: &str,
) -> Result<Vec<AccountNode>, CloudError> {
    let mut out = Vec::new();
    let mut next_token: Option<String> = None;
    loop {
        let mut body = json!({ "ParentId": parent_id });
        if let Some(tok) = &next_token {
            body["NextToken"] = json!(tok);
        }
        let resp = client
            .aws_json(
                "organizations",
                "us-east-1",
                "AmazonOrganizationsV20161128.ListAccountsForParent",
                &body,
                None,
            )
            .await?;
        if let Some(arr) = resp.get("Accounts").and_then(Value::as_array) {
            for a in arr {
                let Some(id) = a.get("Id").and_then(Value::as_str) else {
                    continue;
                };
                let name = a
                    .get("Name")
                    .and_then(Value::as_str)
                    .unwrap_or(id)
                    .to_string();
                let status = a
                    .get("Status")
                    .and_then(Value::as_str)
                    .unwrap_or("ACTIVE")
                    .to_string();
                out.push(AccountNode {
                    id: id.to_string(),
                    aliases: vec![],
                    display_name: name,
                    ancestry_path: vec![],
                    ancestry_ids: vec![],
                    tags: BTreeMap::new(),
                    inferred_mode: None,
                    status,
                    provider_data: a.clone(),
                });
            }
        }
        next_token = resp
            .get("NextToken")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        if next_token.is_none() {
            break;
        }
    }
    Ok(out)
}

async fn list_ous_for_parent(
    client: &AwsClient,
    parent_id: &str,
) -> Result<Vec<(String, String)>, CloudError> {
    let mut out = Vec::new();
    let mut next_token: Option<String> = None;
    loop {
        let mut body = json!({ "ParentId": parent_id });
        if let Some(tok) = &next_token {
            body["NextToken"] = json!(tok);
        }
        let resp = client
            .aws_json(
                "organizations",
                "us-east-1",
                "AmazonOrganizationsV20161128.ListOrganizationalUnitsForParent",
                &body,
                None,
            )
            .await?;
        if let Some(arr) = resp.get("OrganizationalUnits").and_then(Value::as_array) {
            for ou in arr {
                if let Some(id) = ou.get("Id").and_then(Value::as_str) {
                    let name = ou
                        .get("Name")
                        .and_then(Value::as_str)
                        .unwrap_or(id)
                        .to_string();
                    out.push((id.to_string(), name));
                }
            }
        }
        next_token = resp
            .get("NextToken")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        if next_token.is_none() {
            break;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use kctl_cloud::retry::RetrySchedule;
    use wiremock::matchers::{body_partial_json, header, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::auth::{AwsAuthConfig, AwsCredentialProvider, AwsCredentials};

    fn test_client(uri: String) -> AwsClient {
        kctl_cloud::http_pool::ensure_crypto_provider();
        let http = reqwest::Client::new();
        let auth = Arc::new(AwsCredentialProvider::new(
            http.clone(),
            AwsAuthConfig {
                static_creds: Some(AwsCredentials {
                    access_key_id: "AKIA1111111111111111".into(),
                    secret_access_key: "secret".into(),
                    session_token: None,
                }),
                ..AwsAuthConfig::default()
            },
        ));
        AwsClient::from_parts(http, auth)
            .with_retry_schedule(RetrySchedule::fast_for_tests(1))
            .with_endpoint_override("organizations", uri)
    }

    #[tokio::test]
    async fn resolves_org_ou_account_tree_and_warns_on_denied_ou() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(header(
                "x-amz-target",
                "AmazonOrganizationsV20161128.ListRoots",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "Roots": [{ "Id": "r-root", "Name": "Root" }]
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(header(
                "x-amz-target",
                "AmazonOrganizationsV20161128.ListAccountsForParent",
            ))
            .and(body_partial_json(json!({ "ParentId": "r-root" })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "Accounts": [
                    { "Id": "111111111111", "Name": "mgmt", "Status": "ACTIVE" },
                    { "Id": "999999999999", "Name": "closed", "Status": "SUSPENDED" }
                ]
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(header(
                "x-amz-target",
                "AmazonOrganizationsV20161128.ListOrganizationalUnitsForParent",
            ))
            .and(body_partial_json(json!({ "ParentId": "r-root" })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "OrganizationalUnits": [
                    { "Id": "ou-prod", "Name": "Production" },
                    { "Id": "ou-denied", "Name": "Restricted" }
                ]
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(header(
                "x-amz-target",
                "AmazonOrganizationsV20161128.ListAccountsForParent",
            ))
            .and(body_partial_json(json!({ "ParentId": "ou-prod" })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "Accounts": [{ "Id": "222222222222", "Name": "prod-app", "Status": "ACTIVE" }]
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(header(
                "x-amz-target",
                "AmazonOrganizationsV20161128.ListOrganizationalUnitsForParent",
            ))
            .and(body_partial_json(json!({ "ParentId": "ou-prod" })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "OrganizationalUnits": []
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(header(
                "x-amz-target",
                "AmazonOrganizationsV20161128.ListAccountsForParent",
            ))
            .and(body_partial_json(json!({ "ParentId": "ou-denied" })))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "__type": "AccessDeniedException",
                "message": "not authorized for ou-denied"
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(header(
                "x-amz-target",
                "AmazonOrganizationsV20161128.ListOrganizationalUnitsForParent",
            ))
            .and(body_partial_json(json!({ "ParentId": "ou-denied" })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "OrganizationalUnits": []
            })))
            .mount(&server)
            .await;

        let client = test_client(server.uri());
        let query = CloudScopeQuery {
            provider: Some(CloudProvider::Aws),
            roots: vec![ScopeRoot::Root("o-example".into())],
            recursive: true,
            ..CloudScopeQuery::default()
        };
        let tree = resolve_aws_scope(
            &client,
            &query,
            &AwsScopeOptions {
                aggregator_region: Some("us-east-1".into()),
            },
        )
        .await
        .unwrap();

        assert_eq!(tree.accounts.len(), 2);
        assert_eq!(tree.accounts[0].id, "111111111111");
        assert_eq!(tree.accounts[1].id, "222222222222");
        assert_eq!(tree.accounts[1].ancestry_path, vec!["Root", "Production"]);
        assert_eq!(tree.warnings.len(), 1);
        assert_eq!(tree.warnings[0].scope, "ou-denied");
    }
}
