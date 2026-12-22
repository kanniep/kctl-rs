//! Huawei Cloud service adapters and HwcBackend implementing ProviderBackend.

pub mod ecs;
pub mod rds;

use std::borrow::Cow;
use std::sync::Arc;

use kctl_cloud::discover_2d::{Discover2dOptions, two_stage_discover_2d};
use kctl_cloud::{
    BoxFuture, CloudError, CloudProvider, CloudScopeQuery, CloudScopeTree, ColumnSpec, ColumnWidth,
    FleetFilter, FleetIndex, ProviderBackend, ResourceId, ResourceLocator, TabularRow,
    ViewCapabilities, ViewDiscoveryBatch, ViewSpec,
};
use serde_json::Value;

use crate::client::HwcClient;
use crate::index::HwcRmsIndex;
use crate::scope::{HwcScopeOptions, resolve_hwc_scope};

/// Columns for the HWC Config RMS fleet inventory view.
pub const RMS_COLUMNS: &[ColumnSpec] = &[
    ColumnSpec::col("account", "EP", ColumnWidth::Fixed(12), false),
    ColumnSpec::col("region", "REGION", ColumnWidth::Fixed(16), false),
    ColumnSpec::col("type", "TYPE", ColumnWidth::Fixed(24), false),
    ColumnSpec::col("name", "NAME", ColumnWidth::Min(20), false),
    ColumnSpec::extra("id", "ID", ColumnWidth::Min(24)),
];

/// Declarative ViewSpec for HWC Config RMS.
pub const RMS_VIEW: ViewSpec = ViewSpec {
    provider: CloudProvider::Hwc,
    key: "rms",
    label: "Config RMS",
    aliases: &["resources", "inventory"],
    columns: RMS_COLUMNS,
    capabilities: ViewCapabilities::read_only(),
};

/// All HWC views exposed to the generic TUI table renderer.
pub const HWC_VIEWS: &[ViewSpec] = &[RMS_VIEW, ecs::ECS_VIEW, rds::RDS_VIEW];

/// TabularRow wrapper over a ResourceLocator returned by Config RMS.
#[derive(Debug, Clone)]
pub struct HwcFleetRow(pub ResourceLocator);

impl TabularRow for HwcFleetRow {
    fn resource_id(&self) -> ResourceId {
        ResourceId::for_provider(
            CloudProvider::Hwc,
            &self.0.resource_type,
            &self.0.account,
            &self.0.region,
            &self.0.name,
            &self.0.id,
        )
    }

    fn cell(&self, col_key: &str) -> Cow<'_, str> {
        match col_key {
            "account" => Cow::Borrowed(&self.0.account),
            "region" => Cow::Borrowed(&self.0.region),
            "type" => Cow::Borrowed(&self.0.resource_type),
            "name" => Cow::Borrowed(&self.0.name),
            "id" => Cow::Borrowed(&self.0.id),
            _ => Cow::Borrowed("-"),
        }
    }

    fn raw(&self) -> &Value {
        &self.0.provider_data
    }
}

/// Object-safe Huawei Cloud backend registered with kctl-tui and kctl-cli.
pub struct HwcBackend {
    client: Arc<HwcClient>,
    domain_id: Option<String>,
    default_regions: Vec<String>,
    default_ep: Option<String>,
}

impl HwcBackend {
    /// Construct a new HwcBackend.
    pub fn new(
        client: Arc<HwcClient>,
        domain_id: Option<String>,
        default_regions: Vec<String>,
        default_ep: Option<String>,
    ) -> Self {
        let regions = if default_regions.is_empty() {
            vec!["ap-southeast-3".to_string()]
        } else {
            default_regions
        };
        Self {
            client,
            domain_id,
            default_regions: regions,
            default_ep,
        }
    }

    /// Access the underlying HwcClient.
    pub fn client(&self) -> &Arc<HwcClient> {
        &self.client
    }
}

impl ProviderBackend for HwcBackend {
    fn provider(&self) -> CloudProvider {
        CloudProvider::Hwc
    }

    fn views(&self) -> &'static [ViewSpec] {
        HWC_VIEWS
    }

    fn default_view_key(&self) -> &'static str {
        "ecs"
    }

    fn resolve_scope<'a>(
        &'a self,
        query: &'a CloudScopeQuery,
    ) -> BoxFuture<'a, Result<CloudScopeTree, CloudError>> {
        Box::pin(async move {
            resolve_hwc_scope(
                &self.client,
                query,
                &HwcScopeOptions {
                    domain_id: self.domain_id.clone(),
                    default_enterprise_project: self.default_ep.clone(),
                },
            )
            .await
        })
    }

    fn discover_view<'a>(
        &'a self,
        view_key: &'a str,
        scope: &'a CloudScopeTree,
    ) -> BoxFuture<'a, Result<ViewDiscoveryBatch, CloudError>> {
        Box::pin(async move {
            let idx = HwcRmsIndex::new(Arc::clone(&self.client));
            let opts = Discover2dOptions {
                regions: self.default_regions.clone(),
                regional: true,
                concurrency: 16,
            };

            match view_key {
                "rms" | "resources" | "inventory" => {
                    let batch = idx
                        .search(&scope.fleet_roots, &FleetFilter::default())
                        .await?;
                    let rows: Vec<Box<dyn TabularRow>> = batch
                        .items
                        .into_iter()
                        .map(|loc| Box::new(HwcFleetRow(loc)) as Box<dyn TabularRow>)
                        .collect();
                    let warnings = batch
                        .warnings
                        .into_iter()
                        .map(|w| format!("{}: {}", w.scope, w.message))
                        .collect();
                    Ok(ViewDiscoveryBatch {
                        rows,
                        scanned_targets: scope.scan_targets(&self.default_regions),
                        warnings,
                    })
                }
                "ecs" | "servers" | "vm" => {
                    let filter = FleetFilter {
                        resource_types: vec!["ecs.cloudservers".into()],
                        ..FleetFilter::default()
                    };
                    let res =
                        two_stage_discover_2d(scope, Some(&idx), &filter, &opts, None, |target| {
                            let c = Arc::clone(&self.client);
                            async move {
                                let region = target.region.as_deref().unwrap_or("ap-southeast-3");
                                let pid = c
                                    .project_id_for_region(region)
                                    .await
                                    .unwrap_or_else(|| target.account.clone());
                                ecs::list_ecs_servers(&c, region, &pid, Some(&target.account)).await
                            }
                        })
                        .await?;
                    Ok(ViewDiscoveryBatch {
                        rows: res
                            .items
                            .into_iter()
                            .map(|r| Box::new(r) as Box<dyn TabularRow>)
                            .collect(),
                        scanned_targets: res.scanned_targets,
                        warnings: res
                            .warnings
                            .into_iter()
                            .map(|w| format!("{}: {}", w.scope, w.message))
                            .collect(),
                    })
                }
                "rds" | "db" | "sql" => {
                    let filter = FleetFilter {
                        resource_types: vec!["rds.instances".into()],
                        ..FleetFilter::default()
                    };
                    let res =
                        two_stage_discover_2d(scope, Some(&idx), &filter, &opts, None, |target| {
                            let c = Arc::clone(&self.client);
                            async move {
                                let region = target.region.as_deref().unwrap_or("ap-southeast-3");
                                let pid = c
                                    .project_id_for_region(region)
                                    .await
                                    .unwrap_or_else(|| target.account.clone());
                                rds::list_rds_instances(&c, region, &pid).await
                            }
                        })
                        .await?;
                    Ok(ViewDiscoveryBatch {
                        rows: res
                            .items
                            .into_iter()
                            .map(|r| Box::new(r) as Box<dyn TabularRow>)
                            .collect(),
                        scanned_targets: res.scanned_targets,
                        warnings: res
                            .warnings
                            .into_iter()
                            .map(|w| format!("{}: {}", w.scope, w.message))
                            .collect(),
                    })
                }
                other => Err(CloudError::transport(
                    CloudProvider::Hwc,
                    format!("unknown HWC view: {other}"),
                )),
            }
        })
    }

    fn inspect_raw<'a>(&'a self, id: &'a ResourceId) -> BoxFuture<'a, Result<Value, CloudError>> {
        Box::pin(async move {
            let pid = self
                .client
                .project_id_for_region(&id.location)
                .await
                .unwrap_or_else(|| id.project.clone());
            match id.service.as_str() {
                "ecs" => {
                    let path = format!("/v1/{pid}/cloudservers/{}", id.full_name);
                    self.client
                        .get_json("ecs", Some(&id.location), &path, &[])
                        .await
                }
                "rds" => {
                    let path = format!("/v3/{pid}/instances");
                    self.client
                        .get_json(
                            "rds",
                            Some(&id.location),
                            &path,
                            &[("id".into(), id.full_name.clone())],
                        )
                        .await
                }
                _ => Ok(serde_json::json!({ "id": id.full_name })),
            }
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

    async fn test_backend(uri: &str) -> HwcBackend {
        let http = build_http_client(CloudProvider::Hwc, &HttpPoolOptions::default())
            .await
            .unwrap();
        let auth = HwcAuthProvider::new(
            http.clone(),
            HwcAuthMode::Token {
                token: "tok".into(),
            },
        );
        let client = Arc::new(HwcClient::with_endpoint(http, auth, uri, None));
        client
            .set_region_project("ap-southeast-2", "proj-bkk")
            .await;
        HwcBackend::new(
            client,
            Some("demo-domain".into()),
            vec!["ap-southeast-2".into()],
            Some("0".into()),
        )
    }

    #[tokio::test]
    async fn hwc_backend_metadata_scope_discover_and_inspect() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v3/auth/projects"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "projects": [{
                    "id": "proj-bkk",
                    "name": "ap-southeast-2",
                    "enabled": true
                }]
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v1/proj-bkk/cloudservers/detail"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "servers": [{
                    "id": "ecs-1",
                    "name": "app-1",
                    "status": "ACTIVE",
                    "flavor": { "id": "s6.large.2", "vcpus": "2", "ram": "4096" },
                    "OS-EXT-AZ:availability_zone": "ap-southeast-2a",
                    "enterprise_project_id": "0"
                }]
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v3/proj-bkk/instances"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "instances": [{
                    "id": "rds-1",
                    "name": "pg-prod",
                    "status": "ACTIVE",
                    "flavor_ref": "rds.pg.n1.large.2",
                    "datastore": { "type": "PostgreSQL", "version": "16" },
                    "volume": { "type": "CLOUDSSD", "size": 100 },
                    "enterprise_project_id": "0"
                }]
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v1/proj-bkk/cloudservers/ecs-1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "server": { "id": "ecs-1", "name": "app-1" }
            })))
            .mount(&server)
            .await;

        let backend = test_backend(&server.uri()).await;
        assert_eq!(backend.provider(), CloudProvider::Hwc);
        assert_eq!(backend.default_view_key(), "ecs");
        assert_eq!(backend.views().len(), 3);
        let _ = backend.client();

        let tree = backend
            .resolve_scope(&CloudScopeQuery {
                provider: Some(CloudProvider::Hwc),
                roots: vec![kctl_cloud::ScopeRoot::Group("0".into())],
                regions: vec!["ap-southeast-2".into()],
                env_mode: None,
                recursive: false,
                accessible: false,
            })
            .await
            .unwrap();
        assert_eq!(tree.accounts.len(), 1);

        let ecs_batch = backend.discover_view("ecs", &tree).await.unwrap();
        assert_eq!(ecs_batch.rows.len(), 1);

        let rds_batch = backend.discover_view("rds", &tree).await.unwrap();
        assert_eq!(rds_batch.rows.len(), 1);

        assert!(backend.discover_view("cce", &tree).await.is_err());

        let ecs_id = ResourceId::for_provider(
            CloudProvider::Hwc,
            "ecs",
            "0",
            "ap-southeast-2",
            "app-1",
            "ecs-1",
        );
        let raw_ecs = backend.inspect_raw(&ecs_id).await.unwrap();
        assert_eq!(raw_ecs["server"]["id"], "ecs-1");

        let rds_id = ResourceId::for_provider(
            CloudProvider::Hwc,
            "rds",
            "0",
            "ap-southeast-2",
            "pg-prod",
            "rds-1",
        );
        let raw_rds = backend.inspect_raw(&rds_id).await.unwrap();
        assert_eq!(raw_rds["instances"][0]["id"], "rds-1");

        let other_id = ResourceId::for_provider(
            CloudProvider::Hwc,
            "obs",
            "0",
            "ap-southeast-2",
            "bucket",
            "bucket",
        );
        let raw_other = backend.inspect_raw(&other_id).await.unwrap();
        assert_eq!(raw_other["id"], "bucket");
    }
}
