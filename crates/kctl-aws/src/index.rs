//! AWS fleet indexes: Resource Explorer 2 (primary) + Resource Groups Tagging API (fallback).

use std::collections::BTreeMap;
use std::sync::Arc;

use kctl_cloud::{
    BoxFuture, CloudError, CloudProvider, CloudScopeWarning, FleetFilter, FleetIndex, FleetScope,
    FleetSearchBatch, ResourceLocator,
};
use reqwest::Method;
use serde_json::{Value, json};

use crate::client::AwsClient;

/// Resource Explorer 2 (`POST /Search`, `restJson1`) fleet index.
pub struct ResourceExplorer2Index {
    client: Arc<AwsClient>,
    default_region: String,
    view_arn: Option<String>,
}

impl ResourceExplorer2Index {
    pub fn new(client: Arc<AwsClient>, aggregator_region: impl Into<String>) -> Self {
        Self {
            client,
            default_region: aggregator_region.into(),
            view_arn: None,
        }
    }

    pub fn with_view_arn(mut self, view_arn: impl Into<String>) -> Self {
        self.view_arn = Some(view_arn.into());
        self
    }

    fn build_query_string(filter: &FleetFilter) -> String {
        let mut parts = Vec::new();
        if let Some(q) = &filter.query
            && !q.trim().is_empty()
        {
            parts.push(q.trim().to_string());
        }
        if !filter.resource_types.is_empty() {
            for rt in &filter.resource_types {
                parts.push(format!("resourcetype:{rt}"));
            }
        }
        for (k, v) in &filter.tags {
            match v {
                Some(val) => parts.push(format!("tag:{k}={val}")),
                None => parts.push(format!("tag.key:{k}")),
            }
        }
        parts.join(" ")
    }
}

impl FleetIndex for ResourceExplorer2Index {
    fn provider(&self) -> CloudProvider {
        CloudProvider::Aws
    }

    fn search<'a>(
        &'a self,
        roots: &'a [FleetScope],
        filter: &'a FleetFilter,
    ) -> BoxFuture<'a, Result<FleetSearchBatch, CloudError>> {
        Box::pin(async move {
            let mut batch = FleetSearchBatch::default();
            let query_string = Self::build_query_string(filter);

            // Deduplicate regions across roots (aggregator index returns fleet-wide hits).
            let mut regions: Vec<String> = roots
                .iter()
                .filter_map(|r| r.region.clone())
                .filter(|r| !r.is_empty())
                .collect();
            if regions.is_empty() {
                regions.push(self.default_region.clone());
            }
            regions.sort();
            regions.dedup();

            for region in regions {
                let mut next_token: Option<String> = None;
                loop {
                    let mut body = json!({
                        "QueryString": query_string,
                        "MaxResults": 1000
                    });
                    if let Some(v) = &self.view_arn {
                        body["ViewArn"] = json!(v);
                    }
                    if let Some(tok) = &next_token {
                        body["NextToken"] = json!(tok);
                    }
                    match self
                        .client
                        .rest_json(
                            "resource-explorer-2",
                            &region,
                            Method::POST,
                            "/Search",
                            &[],
                            Some(&body),
                            None,
                        )
                        .await
                    {
                        Ok(resp) => {
                            if let Some(complete) = resp
                                .get("Count")
                                .and_then(|c| c.get("Complete"))
                                .and_then(Value::as_bool)
                                && !complete
                            {
                                batch.complete = false;
                            }
                            if let Some(arr) = resp.get("Resources").and_then(Value::as_array) {
                                for item in arr {
                                    batch.items.push(parse_re2_resource(item));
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
                        Err(e) => {
                            batch.complete = false;
                            batch.warnings.push(CloudScopeWarning {
                                scope: format!("re2:{region}"),
                                message: e.to_string(),
                            });
                            break;
                        }
                    }
                }
            }

            Ok(batch)
        })
    }
}

fn parse_re2_resource(item: &Value) -> ResourceLocator {
    let arn = item
        .get("Arn")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let account = item
        .get("OwningAccountId")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let region = item
        .get("Region")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let service = item
        .get("Service")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let rtype = item
        .get("ResourceType")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let resource_type = if rtype.contains(':') || service.is_empty() {
        rtype.to_string()
    } else {
        format!("{service}:{rtype}")
    };
    let name = arn
        .rsplit('/')
        .next()
        .or_else(|| arn.rsplit(':').next())
        .unwrap_or(&arn)
        .to_string();

    let mut tags = BTreeMap::new();
    if let Some(props) = item.get("Properties").and_then(Value::as_array) {
        for prop in props {
            if prop.get("Name").and_then(Value::as_str) == Some("tags")
                && let Some(arr) = prop.get("Data").and_then(Value::as_array)
            {
                for t in arr {
                    if let (Some(k), Some(v)) = (
                        t.get("Key").and_then(Value::as_str),
                        t.get("Value").and_then(Value::as_str),
                    ) {
                        tags.insert(k.to_string(), v.to_string());
                    }
                }
            }
        }
    }

    ResourceLocator {
        provider: CloudProvider::Aws,
        account,
        region,
        resource_type,
        name,
        id: arn,
        tags,
        provider_data: item.clone(),
    }
}

/// Regional Resource Groups Tagging API (`GetResources`) fallback index.
pub struct RgtaIndex {
    client: Arc<AwsClient>,
    regions: Vec<String>,
}

impl RgtaIndex {
    pub fn new(client: Arc<AwsClient>, regions: Vec<String>) -> Self {
        Self { client, regions }
    }
}

impl FleetIndex for RgtaIndex {
    fn provider(&self) -> CloudProvider {
        CloudProvider::Aws
    }

    fn search<'a>(
        &'a self,
        roots: &'a [FleetScope],
        filter: &'a FleetFilter,
    ) -> BoxFuture<'a, Result<FleetSearchBatch, CloudError>> {
        Box::pin(async move {
            let mut batch = FleetSearchBatch {
                // RGTA only returns tagged resources, so mark complete = false.
                complete: false,
                ..FleetSearchBatch::default()
            };
            let accounts: Vec<Option<&str>> = if roots.is_empty() {
                vec![None]
            } else {
                roots.iter().map(|r| Some(r.path.as_str())).collect()
            };

            for acct in accounts {
                for region in &self.regions {
                    let mut token: Option<String> = None;
                    loop {
                        let mut body = json!({ "ResourcesPerPage": 100 });
                        if !filter.resource_types.is_empty() {
                            body["ResourceTypeFilters"] = json!(filter.resource_types);
                        }
                        if let Some(tok) = &token {
                            body["PaginationToken"] = json!(tok);
                        }
                        match self
                            .client
                            .aws_json(
                                "tagging",
                                region,
                                "ResourceGroupsTaggingAPI_20170126.GetResources",
                                &body,
                                acct,
                            )
                            .await
                        {
                            Ok(resp) => {
                                if let Some(arr) =
                                    resp.get("ResourceTagMappingList").and_then(Value::as_array)
                                {
                                    for m in arr {
                                        let arn = m
                                            .get("ResourceARN")
                                            .and_then(Value::as_str)
                                            .unwrap_or_default()
                                            .to_string();
                                        let mut tags = BTreeMap::new();
                                        if let Some(ts) = m.get("Tags").and_then(Value::as_array) {
                                            for t in ts {
                                                if let (Some(k), Some(v)) = (
                                                    t.get("Key").and_then(Value::as_str),
                                                    t.get("Value").and_then(Value::as_str),
                                                ) {
                                                    tags.insert(k.to_string(), v.to_string());
                                                }
                                            }
                                        }
                                        let parts: Vec<&str> = arn.split(':').collect();
                                        let parsed_acct = parts
                                            .get(4)
                                            .copied()
                                            .filter(|s| !s.is_empty())
                                            .unwrap_or_else(|| acct.unwrap_or_default());
                                        let parsed_region = parts
                                            .get(3)
                                            .copied()
                                            .filter(|s| !s.is_empty())
                                            .unwrap_or(region.as_str());
                                        let svc = parts.get(2).copied().unwrap_or_default();
                                        let name =
                                            arn.rsplit('/').next().unwrap_or(&arn).to_string();
                                        batch.items.push(ResourceLocator {
                                            provider: CloudProvider::Aws,
                                            account: parsed_acct.to_string(),
                                            region: parsed_region.to_string(),
                                            resource_type: svc.to_string(),
                                            name,
                                            id: arn,
                                            tags,
                                            provider_data: m.clone(),
                                        });
                                    }
                                }
                                token = resp
                                    .get("PaginationToken")
                                    .and_then(Value::as_str)
                                    .filter(|s| !s.is_empty())
                                    .map(ToString::to_string);
                                if token.is_none() {
                                    break;
                                }
                            }
                            Err(e) => {
                                batch.warnings.push(CloudScopeWarning {
                                    scope: format!("{}/{region}", acct.unwrap_or("caller")),
                                    message: e.to_string(),
                                });
                                break;
                            }
                        }
                    }
                }
            }
            Ok(batch)
        })
    }
}

#[cfg(test)]
mod tests {
    use kctl_cloud::retry::RetrySchedule;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::auth::{AwsAuthConfig, AwsCredentialProvider, AwsCredentials};

    fn test_client(service: &str, uri: String) -> Arc<AwsClient> {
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
        Arc::new(
            AwsClient::from_parts(http, auth)
                .with_retry_schedule(RetrySchedule::fast_for_tests(1))
                .with_endpoint_override(service, uri),
        )
    }

    #[tokio::test]
    async fn re2_search_parses_resources_and_completeness() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/Search"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "Count": { "Complete": true, "TotalResources": 1 },
                "Resources": [{
                    "Arn": "arn:aws:ec2:us-east-1:111111111111:instance/i-0abc",
                    "OwningAccountId": "111111111111",
                    "Region": "us-east-1",
                    "Service": "ec2",
                    "ResourceType": "ec2:instance",
                    "Properties": [{
                        "Name": "tags",
                        "Data": [{ "Key": "env", "Value": "prod" }]
                    }]
                }]
            })))
            .mount(&server)
            .await;

        let idx = ResourceExplorer2Index::new(
            test_client("resource-explorer-2", server.uri()),
            "us-east-1",
        );
        let batch = idx
            .search(
                &[FleetScope {
                    path: "r-root".into(),
                    region: Some("us-east-1".into()),
                }],
                &FleetFilter {
                    resource_types: vec!["ec2:instance".into()],
                    ..FleetFilter::default()
                },
            )
            .await
            .unwrap();

        assert!(batch.complete);
        assert_eq!(batch.items.len(), 1);
        assert_eq!(batch.items[0].name, "i-0abc");
        assert_eq!(
            batch.items[0].tags.get("env").map(String::as_str),
            Some("prod")
        );
    }

    #[tokio::test]
    async fn re2_denied_records_non_fatal_warning_and_incomplete_flag() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/Search"))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "__type": "AccessDeniedException",
                "message": "no RE2 access"
            })))
            .mount(&server)
            .await;

        let idx = ResourceExplorer2Index::new(
            test_client("resource-explorer-2", server.uri()),
            "us-east-1",
        );
        let batch = idx
            .search(
                &[FleetScope {
                    path: "r-root".into(),
                    region: Some("us-east-1".into()),
                }],
                &FleetFilter::default(),
            )
            .await
            .unwrap();

        assert!(!batch.complete);
        assert_eq!(batch.warnings.len(), 1);
    }
}
