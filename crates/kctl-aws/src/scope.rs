//! AWS Organizations recursive `Org -> OU -> Account` scope resolver.
//!
//! Calls `AmazonOrganizationsV20161128.{ListRoots, ListOrganizationalUnitsForParent,
//! ListAccountsForParent, DescribeAccount}`. Denied OUs surface as non-fatal
//! [CloudScopeWarning]s so sibling OUs and accounts always complete.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use futures::stream::{FuturesUnordered, StreamExt};
use kctl_cloud::{
    AccountNode, CloudError, CloudHierarchyNode, CloudNodeKind, CloudProvider, CloudScopeQuery,
    CloudScopeTree, CloudScopeWarning, FleetScope, ScopeRoot,
};
use serde_json::{Value, json};

use crate::client::AwsClient;

/// Bounded concurrent fan-out for Organizations OU & account discovery.
const DEFAULT_SCOPE_CONCURRENCY: usize = 16;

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

    enum RootEntry {
        Walk {
            kind: CloudNodeKind,
            id: String,
            display_name: String,
            recursive: bool,
        },
        Unit(String),
        Warning(CloudScopeWarning),
    }

    let mut entries = Vec::new();
    if query.roots.is_empty() && query.accessible {
        // Discover from Organization root(s).
        let roots = list_org_roots(client).await?;
        for (root_id, root_name) in roots {
            entries.push(RootEntry::Walk {
                kind: CloudNodeKind::Management,
                id: root_id,
                display_name: root_name,
                recursive: query.recursive,
            });
        }
    } else {
        for root in &query.roots {
            match root {
                ScopeRoot::Root(org_or_root_id) => {
                    // If caller passed "o-...", resolve its r-* root IDs via ListRoots.
                    let parent_ids = if org_or_root_id.starts_with("o-") {
                        match list_org_roots(client).await {
                            Ok(list) if !list.is_empty() => list,
                            Ok(_) => vec![(org_or_root_id.clone(), org_or_root_id.clone())],
                            Err(e) => {
                                entries.push(RootEntry::Warning(CloudScopeWarning {
                                    scope: org_or_root_id.clone(),
                                    message: e.to_string(),
                                }));
                                continue;
                            }
                        }
                    } else {
                        vec![(org_or_root_id.clone(), org_or_root_id.clone())]
                    };
                    for (pid, pname) in parent_ids {
                        entries.push(RootEntry::Walk {
                            kind: CloudNodeKind::Management,
                            id: pid,
                            display_name: pname,
                            recursive: true,
                        });
                    }
                }
                ScopeRoot::Group(ou_id) => {
                    entries.push(RootEntry::Walk {
                        kind: CloudNodeKind::Group,
                        id: ou_id.clone(),
                        display_name: ou_id.clone(),
                        recursive: query.recursive,
                    });
                }
                ScopeRoot::Unit(acct_id) => {
                    entries.push(RootEntry::Unit(acct_id.clone()));
                }
            }
        }
    }

    let seeds: Vec<(String, bool)> = entries
        .iter()
        .filter_map(|e| match e {
            RootEntry::Walk { id, recursive, .. } => Some((id.clone(), *recursive)),
            _ => None,
        })
        .collect();
    let fetched = fetch_ou_graph(client, seeds, DEFAULT_SCOPE_CONCURRENCY).await;

    for entry in entries {
        match entry {
            RootEntry::Walk {
                kind,
                id,
                display_name,
                recursive,
            } => {
                let mut node = CloudHierarchyNode {
                    kind,
                    id: id.clone(),
                    display_name: display_name.clone(),
                    children: Vec::new(),
                };
                let mut active_ancestors = BTreeSet::new();
                build_subtree(
                    &fetched,
                    &id,
                    &[display_name],
                    std::slice::from_ref(&id),
                    recursive,
                    &mut active_ancestors,
                    &mut node.children,
                    &mut tree.accounts,
                    &mut seen_accounts,
                    &mut tree.warnings,
                );
                tree.fleet_roots.push(FleetScope {
                    path: id,
                    region: opts.aggregator_region.clone(),
                });
                tree.roots.push(node);
            }
            RootEntry::Unit(acct_id) => {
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
                        path: acct_id,
                        region: opts.aggregator_region.clone(),
                    });
                }
            }
            RootEntry::Warning(w) => tree.warnings.push(w),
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

struct ParentFetch {
    accounts: Result<Vec<AccountNode>, String>,
    ous: Option<Result<Vec<(String, String)>, String>>,
}

/// Bounded-concurrency OU graph fetch using `FuturesUnordered` with cycle detection.
async fn fetch_ou_graph(
    client: &AwsClient,
    seeds: Vec<(String, bool)>,
    concurrency: usize,
) -> BTreeMap<String, ParentFetch> {
    let limit = concurrency.max(1);

    // Merge duplicate seeds so if any seed asks for recursive traversal, we fetch child OUs.
    let mut seed_map: BTreeMap<String, bool> = BTreeMap::new();
    let mut seed_order: Vec<String> = Vec::new();
    for (id, recursive) in seeds {
        match seed_map.get_mut(&id) {
            Some(prev) => *prev = *prev || recursive,
            None => {
                seed_map.insert(id.clone(), recursive);
                seed_order.push(id);
            }
        }
    }

    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut pending: VecDeque<(String, bool)> = VecDeque::new();
    for id in seed_order {
        let recursive = seed_map[&id];
        if visited.insert(id.clone()) {
            pending.push_back((id, recursive));
        }
    }

    let mut in_flight = FuturesUnordered::new();
    let mut fetched: BTreeMap<String, ParentFetch> = BTreeMap::new();

    loop {
        while in_flight.len() < limit {
            let Some((pid, recursive)) = pending.pop_front() else {
                break;
            };
            in_flight.push(async move {
                let (accounts, ous) = if recursive {
                    let (a, o) = tokio::join!(
                        list_accounts_for_parent(client, &pid),
                        list_ous_for_parent(client, &pid),
                    );
                    (
                        a.map_err(|e| e.to_string()),
                        Some(o.map_err(|e| e.to_string())),
                    )
                } else {
                    let a = list_accounts_for_parent(client, &pid)
                        .await
                        .map_err(|e| e.to_string());
                    (a, None)
                };
                (pid, ParentFetch { accounts, ous })
            });
        }

        let Some((pid, parent_fetch)) = in_flight.next().await else {
            break;
        };

        if let Some(Ok(ref child_ous)) = parent_fetch.ous {
            for (ou_id, _) in child_ous {
                if visited.insert(ou_id.clone()) {
                    pending.push_back((ou_id.clone(), true));
                }
            }
        }
        fetched.insert(pid, parent_fetch);
    }

    fetched
}

#[allow(clippy::too_many_arguments)]
fn build_subtree(
    fetched: &BTreeMap<String, ParentFetch>,
    parent_id: &str,
    ancestry_path: &[String],
    ancestry_ids: &[String],
    recursive: bool,
    active_ancestors: &mut BTreeSet<String>,
    children_out: &mut Vec<CloudHierarchyNode>,
    accounts_out: &mut Vec<AccountNode>,
    seen_accounts: &mut BTreeSet<String>,
    warnings: &mut Vec<CloudScopeWarning>,
) {
    if !active_ancestors.insert(parent_id.to_string()) {
        return;
    }

    let Some(entry) = fetched.get(parent_id) else {
        active_ancestors.remove(parent_id);
        return;
    };

    // 1. Direct child accounts
    match &entry.accounts {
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
                        ..acct.clone()
                    });
                }
            }
        }
        Err(msg) => warnings.push(CloudScopeWarning {
            scope: parent_id.to_string(),
            message: msg.clone(),
        }),
    }

    if recursive && let Some(ous_res) = &entry.ous {
        // 2. Child OUs
        match ous_res {
            Ok(ous) => {
                for (ou_id, ou_name) in ous {
                    if active_ancestors.contains(ou_id) {
                        continue;
                    }
                    let mut ou_node = CloudHierarchyNode {
                        kind: CloudNodeKind::Group,
                        id: ou_id.clone(),
                        display_name: ou_name.clone(),
                        children: Vec::new(),
                    };
                    let mut next_path = ancestry_path.to_vec();
                    next_path.push(ou_name.clone());
                    let mut next_ids = ancestry_ids.to_vec();
                    next_ids.push(ou_id.clone());
                    build_subtree(
                        fetched,
                        ou_id,
                        &next_path,
                        &next_ids,
                        true,
                        active_ancestors,
                        &mut ou_node.children,
                        accounts_out,
                        seen_accounts,
                        warnings,
                    );
                    children_out.push(ou_node);
                }
            }
            Err(msg) => warnings.push(CloudScopeWarning {
                scope: parent_id.to_string(),
                message: msg.clone(),
            }),
        }
    }

    active_ancestors.remove(parent_id);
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

    #[tokio::test]
    async fn resolves_multi_ou_subtree_concurrently_with_deterministic_order() {
        use std::sync::Mutex;
        use std::time::{Duration, Instant};
        use wiremock::{Request, Respond};

        struct OuResponder {
            child_arrivals: Arc<Mutex<Vec<Instant>>>,
        }

        impl Respond for OuResponder {
            fn respond(&self, request: &Request) -> ResponseTemplate {
                let target = request
                    .headers
                    .get("x-amz-target")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default();
                let body: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
                let parent = body
                    .get("ParentId")
                    .and_then(Value::as_str)
                    .unwrap_or_default();

                if target.ends_with("ListAccountsForParent") {
                    if parent.starts_with("ou-") {
                        self.child_arrivals.lock().unwrap().push(Instant::now());
                    }
                    match parent {
                        "r-root" => ResponseTemplate::new(200).set_body_json(json!({
                            "Accounts": [{ "Id": "100000000001", "Name": "root-acct", "Status": "ACTIVE" }]
                        })),
                        "ou-a" => ResponseTemplate::new(200)
                            .set_delay(Duration::from_millis(90))
                            .set_body_json(json!({
                                "Accounts": [{ "Id": "200000000002", "Name": "acct-a", "Status": "ACTIVE" }]
                            })),
                        "ou-b" => ResponseTemplate::new(400).set_body_json(json!({
                            "__type": "AccessDeniedException",
                            "message": "denied on ou-b"
                        })),
                        "ou-c" => ResponseTemplate::new(200)
                            .set_delay(Duration::from_millis(5))
                            .set_body_json(json!({
                                "Accounts": [{ "Id": "300000000003", "Name": "acct-c", "Status": "ACTIVE" }]
                            })),
                        "ou-c1" => ResponseTemplate::new(200).set_body_json(json!({
                            "Accounts": [{ "Id": "400000000004", "Name": "acct-c1", "Status": "ACTIVE" }]
                        })),
                        _ => ResponseTemplate::new(200).set_body_json(json!({ "Accounts": [] })),
                    }
                } else {
                    match parent {
                        "r-root" => ResponseTemplate::new(200).set_body_json(json!({
                            "OrganizationalUnits": [
                                { "Id": "ou-a", "Name": "Alpha" },
                                { "Id": "ou-b", "Name": "Beta" },
                                { "Id": "ou-c", "Name": "Gamma" }
                            ]
                        })),
                        "ou-c" => ResponseTemplate::new(200).set_body_json(json!({
                            "OrganizationalUnits": [
                                { "Id": "ou-c1", "Name": "GammaSub" }
                            ]
                        })),
                        _ => ResponseTemplate::new(200)
                            .set_body_json(json!({ "OrganizationalUnits": [] })),
                    }
                }
            }
        }

        let server = MockServer::start().await;
        let child_arrivals = Arc::new(Mutex::new(Vec::new()));
        Mock::given(method("POST"))
            .respond_with(OuResponder {
                child_arrivals: Arc::clone(&child_arrivals),
            })
            .mount(&server)
            .await;

        let client = test_client(server.uri());
        let query = CloudScopeQuery {
            provider: Some(CloudProvider::Aws),
            roots: vec![ScopeRoot::Root("r-root".into())],
            recursive: true,
            ..CloudScopeQuery::default()
        };
        let tree = resolve_aws_scope(&client, &query, &AwsScopeOptions::default())
            .await
            .unwrap();

        let ids: Vec<&str> = tree.accounts.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "100000000001",
                "200000000002",
                "300000000003",
                "400000000004"
            ]
        );
        assert_eq!(
            tree.accounts[3].ancestry_path,
            vec!["r-root", "Gamma", "GammaSub"]
        );
        assert_eq!(tree.warnings.len(), 1);
        assert_eq!(tree.warnings[0].scope, "ou-b");

        // All 3 sibling OUs (ou-a, ou-b, ou-c) should arrive before ou-a's 90ms delay completes.
        let times = child_arrivals.lock().unwrap();
        assert!(times.len() >= 3);
        assert!(
            times[2].duration_since(times[0]) < Duration::from_millis(85),
            "expected sibling OUs to be fetched concurrently, spread was {:?}",
            times[2].duration_since(times[0])
        );
    }

    #[tokio::test]
    async fn handles_ou_cycle_without_infinite_loop() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(header(
                "x-amz-target",
                "AmazonOrganizationsV20161128.ListAccountsForParent",
            ))
            .and(body_partial_json(json!({ "ParentId": "ou-a" })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "Accounts": [{ "Id": "111111111111", "Name": "a", "Status": "ACTIVE" }]
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(header(
                "x-amz-target",
                "AmazonOrganizationsV20161128.ListOrganizationalUnitsForParent",
            ))
            .and(body_partial_json(json!({ "ParentId": "ou-a" })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "OrganizationalUnits": [{ "Id": "ou-b", "Name": "B" }]
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(header(
                "x-amz-target",
                "AmazonOrganizationsV20161128.ListAccountsForParent",
            ))
            .and(body_partial_json(json!({ "ParentId": "ou-b" })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "Accounts": [{ "Id": "222222222222", "Name": "b", "Status": "ACTIVE" }]
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(header(
                "x-amz-target",
                "AmazonOrganizationsV20161128.ListOrganizationalUnitsForParent",
            ))
            .and(body_partial_json(json!({ "ParentId": "ou-b" })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "OrganizationalUnits": [{ "Id": "ou-a", "Name": "A-cycle" }]
            })))
            .mount(&server)
            .await;

        let client = test_client(server.uri());
        let query = CloudScopeQuery {
            provider: Some(CloudProvider::Aws),
            roots: vec![ScopeRoot::Group("ou-a".into())],
            recursive: true,
            ..CloudScopeQuery::default()
        };
        let tree = resolve_aws_scope(&client, &query, &AwsScopeOptions::default())
            .await
            .unwrap();

        let ids: Vec<&str> = tree.accounts.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, vec!["111111111111", "222222222222"]);
        assert!(tree.warnings.is_empty());
    }
}
