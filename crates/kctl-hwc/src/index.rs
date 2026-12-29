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
use tokio::task::JoinSet;

use crate::client::HwcClient;

/// Bounded concurrent fan-out for multi-domain Config RMS searches.
const RMS_CONCURRENCY: usize = 8;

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
            struct ScopeOutcome {
                items: Vec<ResourceLocator>,
                complete: bool,
                warning: Option<CloudScopeWarning>,
            }

            let filter = Arc::new(filter.clone());
            let mut in_flight: JoinSet<(usize, Result<ScopeOutcome, CloudError>)> = JoinSet::new();
            let mut outcomes: Vec<(usize, Result<ScopeOutcome, CloudError>)> =
                Vec::with_capacity(scopes.len());

            for (idx, scope) in scopes.iter().enumerate() {
                if in_flight.len() >= RMS_CONCURRENCY
                    && let Some(joined) = in_flight.join_next().await
                {
                    let res = joined.map_err(|e| {
                        CloudError::transport(
                            CloudProvider::Hwc,
                            format!("rms search task failed: {e}"),
                        )
                    })?;
                    outcomes.push(res);
                }

                let client = Arc::clone(&self.client);
                let scope = scope.clone();
                let filter = Arc::clone(&filter);
                in_flight.spawn(async move {
                    let domain_id = scope.path.as_str();
                    let path = format!("/v1/resource-manager/domains/{domain_id}/all-resources");
                    let mut marker: Option<String> = None;
                    let mut items = Vec::new();
                    let mut complete = true;
                    let mut warning = None;

                    loop {
                        let mut query = vec![("limit".to_string(), "200".to_string())];
                        if let Some(rt) = filter.resource_types.first() {
                            query.push(("type".to_string(), rt.clone()));
                        }
                        if let Some(m) = &marker {
                            query.push(("marker".to_string(), m.clone()));
                        }

                        let resp: RmsResponse = match client
                            .get_json("rms", scope.region.as_deref(), &path, &query)
                            .await
                        {
                            Ok(r) => r,
                            Err(e)
                                if e.is_permission_denied()
                                    || e.is_not_found()
                                    || e.is_api_disabled() =>
                            {
                                complete = false;
                                warning = Some(CloudScopeWarning {
                                    scope: format!("hwc:rms/{domain_id}"),
                                    message: format!("Config RMS unavailable: {}", e.message),
                                });
                                break;
                            }
                            Err(e) => return (idx, Err(e)),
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
                            items.push(ResourceLocator {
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

                    (
                        idx,
                        Ok(ScopeOutcome {
                            items,
                            complete,
                            warning,
                        }),
                    )
                });
            }

            while let Some(joined) = in_flight.join_next().await {
                let res = joined.map_err(|e| {
                    CloudError::transport(
                        CloudProvider::Hwc,
                        format!("rms search task failed: {e}"),
                    )
                })?;
                outcomes.push(res);
            }

            outcomes.sort_by_key(|(idx, _)| *idx);
            let mut batch = FleetSearchBatch::default();
            for (_, outcome) in outcomes {
                let outcome = outcome?;
                if !outcome.complete {
                    batch.complete = false;
                }
                batch.items.extend(outcome.items);
                if let Some(w) = outcome.warning {
                    batch.warnings.push(w);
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

    #[tokio::test]
    async fn searches_multiple_rms_scopes_concurrently_with_deterministic_order_and_warnings() {
        use std::sync::Mutex;
        use std::time::{Duration, Instant};
        use wiremock::{Request, Respond};

        struct RmsResponder {
            arrivals: Arc<Mutex<Vec<Instant>>>,
        }

        impl Respond for RmsResponder {
            fn respond(&self, request: &Request) -> ResponseTemplate {
                self.arrivals.lock().unwrap().push(Instant::now());
                let p = request.url.path();
                if p.contains("/dom-slow/") {
                    ResponseTemplate::new(200)
                        .set_delay(Duration::from_millis(90))
                        .set_body_json(serde_json::json!({
                            "resources": [{
                                "id": "ecs-slow",
                                "name": "web-slow",
                                "provider": "ecs",
                                "type": "cloudservers",
                                "region_id": "ap-southeast-3",
                                "ep_id": "0"
                            }],
                            "page_info": { "next_marker": null }
                        }))
                } else if p.contains("/dom-denied/") {
                    ResponseTemplate::new(403).set_body_json(serde_json::json!({
                        "error_code": "RMS.0001",
                        "error_msg": "access denied"
                    }))
                } else {
                    ResponseTemplate::new(200)
                        .set_delay(Duration::from_millis(5))
                        .set_body_json(serde_json::json!({
                            "resources": [{
                                "id": "ecs-fast",
                                "name": "web-fast",
                                "provider": "ecs",
                                "type": "cloudservers",
                                "region_id": "ap-southeast-1",
                                "ep_id": "ep-2"
                            }],
                            "page_info": { "next_marker": null }
                        }))
                }
            }
        }

        let server = MockServer::start().await;
        let arrivals = Arc::new(Mutex::new(Vec::new()));
        Mock::given(method("GET"))
            .respond_with(RmsResponder {
                arrivals: Arc::clone(&arrivals),
            })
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
                &[
                    FleetScope {
                        path: "dom-slow".into(),
                        region: None,
                    },
                    FleetScope {
                        path: "dom-denied".into(),
                        region: None,
                    },
                    FleetScope {
                        path: "dom-fast".into(),
                        region: None,
                    },
                ],
                &FleetFilter::default(),
            )
            .await
            .unwrap();

        let names: Vec<&str> = batch.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, vec!["web-slow", "web-fast"]);
        assert!(!batch.complete);
        assert_eq!(batch.warnings.len(), 1);
        assert_eq!(batch.warnings[0].scope, "hwc:rms/dom-denied");

        let times = arrivals.lock().unwrap();
        assert_eq!(times.len(), 3);
        assert!(
            times[2].duration_since(times[0]) < Duration::from_millis(85),
            "expected concurrent RMS scope fan-out, spread was {:?}",
            times[2].duration_since(times[0])
        );
    }
}
