//! Huawei Cloud Config RMS FleetIndex implementation.
//!
//! Calls `GET /v1/resource-manager/domains/{domain_id}/all-resources` with marker pagination.

use std::collections::BTreeMap;
use std::sync::Arc;

use kctl_cloud::{
    BoxFuture, CloudError, CloudProvider, CloudScopeWarning, FleetFilter, FleetIndex, FleetScope,
    FleetSearchBatch, ResourceLocator,
};
use serde::{Deserialize, Serialize};

use crate::client::HwcClient;

/// Config RMS fleet index.
#[derive(Clone)]
pub struct HwcRmsIndex {
    client: Arc<HwcClient>,
}

impl HwcRmsIndex {
    /// Construct a new RMS FleetIndex.
    pub fn new(client: Arc<HwcClient>) -> Self {
        Self { client }
    }
}

#[derive(Deserialize)]
struct RmsResponse {
    #[serde(default)]
    resources: Vec<RmsResource>,
    #[serde(default)]
    page_info: Option<RmsPageInfo>,
}

#[derive(Deserialize)]
struct RmsPageInfo {
    #[serde(default)]
    next_marker: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct RmsResource {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    provider: String,
    #[serde(rename = "type", default)]
    resource_type: String,
    #[serde(default)]
    region_id: String,
    #[serde(default)]
    ep_id: String,
    #[serde(default)]
    tags: Option<BTreeMap<String, String>>,
}

impl FleetIndex for HwcRmsIndex {
    fn provider(&self) -> CloudProvider {
        CloudProvider::Hwc
    }

    fn search<'a>(
        &'a self,
        scopes: &'a [FleetScope],
        filter: &'a FleetFilter,
    ) -> BoxFuture<'a, Result<FleetSearchBatch, CloudError>> {
        Box::pin(async move {
            let mut batch = FleetSearchBatch::default();

            for scope in scopes {
                let domain_id = scope.path.as_str();
                let path = format!("/v1/resource-manager/domains/{domain_id}/all-resources");
                let mut marker: Option<String> = None;

                loop {
                    let mut query = vec![("limit".to_string(), "200".to_string())];
                    if let Some(rt) = filter.resource_types.first() {
                        query.push(("type".to_string(), rt.clone()));
                    }
                    if let Some(m) = &marker {
                        query.push(("marker".to_string(), m.clone()));
                    }

                    let resp: RmsResponse = match self
                        .client
                        .get_json("rms", scope.region.as_deref(), &path, &query)
                        .await
                    {
                        Ok(r) => r,
                        Err(e)
                            if e.is_permission_denied()
                                || e.is_not_found()
                                || e.is_api_disabled() =>
                        {
                            batch.complete = false;
                            batch.warnings.push(CloudScopeWarning {
                                scope: format!("hwc:rms/{domain_id}"),
                                message: format!("Config RMS unavailable: {}", e.message),
                            });
                            break;
                        }
                        Err(e) => return Err(e),
                    };

                    for r in resp.resources {
                        let full_type = if r.provider.is_empty() {
                            r.resource_type.clone()
                        } else {
                            format!("{}.{}", r.provider, r.resource_type)
                        };
                        if !filter.resource_types.is_empty()
                            && !filter
                                .resource_types
                                .iter()
                                .any(|ft| ft.eq_ignore_ascii_case(&full_type))
                        {
                            continue;
                        }
                        if let Some(q) = &filter.query
                            && !q.is_empty()
                            && !r.name.contains(q)
                            && !r.id.contains(q)
                        {
                            continue;
                        }
                        let raw = serde_json::to_value(&r).unwrap_or(serde_json::Value::Null);
                        batch.items.push(ResourceLocator {
                            provider: CloudProvider::Hwc,
                            account: if r.ep_id.is_empty() {
                                "0".into()
                            } else {
                                r.ep_id
                            },
                            region: r.region_id,
                            resource_type: full_type,
                            name: r.name,
                            id: r.id,
                            tags: r.tags.unwrap_or_default(),
                            provider_data: raw,
                        });
                    }

                    marker = resp
                        .page_info
                        .and_then(|p| p.next_marker)
                        .filter(|s| !s.is_empty());
                    if marker.is_none() {
                        break;
                    }
                }
            }

            Ok(batch)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{HwcAuthMode, HwcAuthProvider};
    use kctl_cloud::http_pool::{HttpPoolOptions, build_http_client};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn searches_rms_with_marker_pagination() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/resource-manager/domains/dom-1/all-resources"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "resources": [
                    {
                        "id": "ecs-1",
                        "name": "web-01",
                        "provider": "ecs",
                        "type": "cloudservers",
                        "region_id": "ap-southeast-3",
                        "ep_id": "0",
                        "tags": { "env": "prod" }
                    }
                ],
                "page_info": { "next_marker": null }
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
        let client = Arc::new(HwcClient::with_endpoint(http, auth, server.uri(), None));

        let idx = HwcRmsIndex::new(client);
        let batch = idx
            .search(
                &[FleetScope {
                    path: "dom-1".into(),
                    region: None,
                }],
                &FleetFilter::default(),
            )
            .await
            .unwrap();
        assert!(batch.complete);
        assert_eq!(batch.items.len(), 1);
        assert_eq!(batch.items[0].resource_type, "ecs.cloudservers");
        assert_eq!(batch.items[0].name, "web-01");
    }
}
