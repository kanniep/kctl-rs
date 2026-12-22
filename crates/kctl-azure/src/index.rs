//! Azure Resource Graph (ARG) FleetIndex implementation.

use std::collections::BTreeMap;
use std::sync::Arc;

use kctl_cloud::{
    BoxFuture, CloudError, CloudProvider, CloudScopeWarning, FleetFilter, FleetIndex, FleetScope,
    FleetSearchBatch, ResourceLocator,
};
use serde::{Deserialize, Serialize};

use crate::client::AzureClient;

const ARG_API_VERSION: &str = "2022-10-01";
const ARG_PATH: &str = "/providers/Microsoft.ResourceGraph/resources";

/// Azure Resource Graph fleet index.
#[derive(Clone)]
pub struct AzureResourceGraphIndex {
    client: Arc<AzureClient>,
}

impl AzureResourceGraphIndex {
    /// Create a Resource Graph index.
    pub fn new(client: Arc<AzureClient>) -> Self {
        Self { client }
    }
}

#[derive(Serialize)]
struct ArgRequest {
    #[serde(rename = "managementGroups", skip_serializing_if = "Vec::is_empty")]
    management_groups: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    subscriptions: Vec<String>,
    query: String,
    options: ArgOptions,
}

#[derive(Serialize)]
struct ArgOptions {
    #[serde(rename = "resultFormat")]
    result_format: &'static str,
    #[serde(rename = "$top")]
    top: usize,
    #[serde(rename = "$skipToken", skip_serializing_if = "Option::is_none")]
    skip_token: Option<String>,
    #[serde(rename = "allowPartialScopes")]
    allow_partial_scopes: bool,
}

#[derive(Deserialize)]
struct ArgResponse {
    #[serde(default)]
    data: Vec<ArgRow>,
    #[serde(rename = "$skipToken", default)]
    skip_token: Option<String>,
    #[serde(rename = "resultTruncated", default)]
    result_truncated: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct ArgRow {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(rename = "type", default)]
    resource_type: String,
    #[serde(rename = "subscriptionId", default)]
    subscription_id: String,
    #[serde(default)]
    location: String,
    #[serde(default)]
    tags: Option<BTreeMap<String, String>>,
}

/// Build a safe KQL query string from a FleetFilter.
pub fn build_kql(filter: &FleetFilter) -> String {
    let mut clauses = Vec::new();
    if !filter.resource_types.is_empty() {
        let types: Vec<String> = filter
            .resource_types
            .iter()
            .map(|t| format!("'{}'", t.replace('\'', "''").to_lowercase()))
            .collect();
        clauses.push(format!("where tolower(type) in ({})", types.join(", ")));
    }
    if let Some(q) = &filter.query
        && !q.trim().is_empty()
    {
        let escaped = q.trim().replace('\'', "''");
        clauses.push(format!(
            "where name contains '{escaped}' or id contains '{escaped}'"
        ));
    }
    for (k, v) in &filter.tags {
        let ek = k.replace('\'', "''");
        match v {
            Some(val) => {
                let ev = val.replace('\'', "''");
                clauses.push(format!("where tags['{ek}'] == '{ev}'"));
            }
            None => clauses.push(format!("where isnotnull(tags['{ek}'])")),
        }
    }
    let mut kql = "Resources".to_string();
    for c in clauses {
        kql.push_str(" | ");
        kql.push_str(&c);
    }
    kql.push_str(" | project id, name, type, subscriptionId, location, tags");
    kql
}

impl FleetIndex for AzureResourceGraphIndex {
    fn provider(&self) -> CloudProvider {
        CloudProvider::Azure
    }

    fn search<'a>(
        &'a self,
        scopes: &'a [FleetScope],
        filter: &'a FleetFilter,
    ) -> BoxFuture<'a, Result<FleetSearchBatch, CloudError>> {
        Box::pin(async move {
            let kql = build_kql(filter);
            let mut management_groups = Vec::new();
            let mut subscriptions = Vec::new();
            for s in scopes {
                if let Some(mg) = s.path.strip_prefix("mg/") {
                    management_groups.push(mg.to_string());
                } else if let Some(sub) = s.path.strip_prefix("sub/") {
                    subscriptions.push(sub.to_string());
                } else {
                    subscriptions.push(s.path.clone());
                }
            }

            let mut batch = FleetSearchBatch::default();
            let mut skip_token: Option<String> = None;

            loop {
                let req = ArgRequest {
                    management_groups: management_groups.clone(),
                    subscriptions: subscriptions.clone(),
                    query: kql.clone(),
                    options: ArgOptions {
                        result_format: "objectArray",
                        top: 1000,
                        skip_token: skip_token.clone(),
                        allow_partial_scopes: true,
                    },
                };

                let resp: ArgResponse = match self
                    .client
                    .post_json(ARG_PATH, Some(ARG_API_VERSION), &req)
                    .await
                {
                    Ok(r) => r,
                    Err(e) if e.is_permission_denied() || e.is_api_disabled() => {
                        batch.complete = false;
                        batch.warnings.push(CloudScopeWarning {
                            scope: "azure:arg".into(),
                            message: format!("Azure Resource Graph unavailable: {}", e.message),
                        });
                        return Ok(batch);
                    }
                    Err(e) => return Err(e),
                };

                if resp
                    .result_truncated
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case("true"))
                {
                    batch.complete = false;
                }

                for row in resp.data {
                    let raw = serde_json::to_value(&row).unwrap_or(serde_json::Value::Null);
                    batch.items.push(ResourceLocator {
                        provider: CloudProvider::Azure,
                        account: row.subscription_id,
                        region: if row.location.is_empty() {
                            "global".into()
                        } else {
                            row.location
                        },
                        resource_type: row.resource_type,
                        name: row.name,
                        id: row.id,
                        tags: row.tags.unwrap_or_default(),
                        provider_data: raw,
                    });
                }

                skip_token = resp.skip_token.filter(|s| !s.is_empty());
                if skip_token.is_none() {
                    break;
                }
            }

            Ok(batch)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AzureTokenProvider;
    use kctl_cloud::http_pool::{HttpPoolOptions, build_http_client};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn builds_kql_with_filters() {
        let f = FleetFilter {
            resource_types: vec!["Microsoft.App/containerApps".into()],
            query: Some("api".into()),
            tags: vec![("env".into(), Some("prod".into()))],
        };
        let kql = build_kql(&f);
        assert!(kql.contains("microsoft.app/containerapps"));
        assert!(kql.contains("name contains 'api'"));
        assert!(kql.contains("tags['env'] == 'prod'"));
    }

    #[tokio::test]
    async fn searches_resource_graph() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(ARG_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [
                    {
                        "id": "/subscriptions/sub-1/resourceGroups/rg-1/providers/Microsoft.App/containerApps/web",
                        "name": "web",
                        "type": "Microsoft.App/containerApps",
                        "subscriptionId": "sub-1",
                        "location": "eastus",
                        "tags": { "env": "prod" }
                    }
                ],
                "resultTruncated": "false"
            })))
            .mount(&server)
            .await;

        let http = build_http_client(CloudProvider::Azure, &HttpPoolOptions::default())
            .await
            .unwrap();
        let client = Arc::new(AzureClient::with_endpoint(
            http.clone(),
            AzureTokenProvider::static_token(http, "tok"),
            server.uri(),
            None,
        ));
        let idx = AzureResourceGraphIndex::new(client);
        let scopes = vec![FleetScope {
            path: "sub/sub-1".into(),
            region: None,
        }];
        let batch = idx.search(&scopes, &FleetFilter::default()).await.unwrap();
        assert!(batch.complete);
        assert_eq!(batch.items.len(), 1);
        assert_eq!(batch.items[0].name, "web");
        assert_eq!(
            batch.items[0].tags.get("env").map(String::as_str),
            Some("prod")
        );
    }
}
