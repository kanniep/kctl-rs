//! Azure resource service adapters and AzureBackend implementing ProviderBackend.

pub mod containerapps;
pub mod postgres;

use std::borrow::Cow;
use std::sync::Arc;

use kctl_cloud::discover_2d::{Discover2dOptions, two_stage_discover_2d};
use kctl_cloud::{
    BoxFuture, CloudError, CloudProvider, CloudScopeQuery, CloudScopeTree, ColumnSpec, ColumnWidth,
    FleetFilter, FleetIndex, ProviderBackend, ResourceId, ResourceLocator, TabularRow,
    ViewCapabilities, ViewDiscoveryBatch, ViewSpec,
};
use serde_json::Value;

use crate::client::AzureClient;
use crate::index::AzureResourceGraphIndex;
use crate::scope::{AzureScopeOptions, resolve_azure_scope};

/// Columns for the Azure Resource Graph inventory view.
pub const ARG_COLUMNS: &[ColumnSpec] = &[
    ColumnSpec::col("account", "SUBSCRIPTION", ColumnWidth::Fixed(14), false),
    ColumnSpec::col("region", "LOCATION", ColumnWidth::Fixed(14), false),
    ColumnSpec::col("type", "TYPE", ColumnWidth::Fixed(28), false),
    ColumnSpec::col("name", "NAME", ColumnWidth::Min(20), false),
    ColumnSpec::extra("id", "ARM ID", ColumnWidth::Min(30)),
];

/// Declarative ViewSpec for Azure Resource Graph inventory.
pub const ARG_VIEW: ViewSpec = ViewSpec {
    provider: CloudProvider::Azure,
    key: "arg",
    label: "Resource Graph",
    aliases: &["resources", "inventory"],
    columns: ARG_COLUMNS,
    capabilities: ViewCapabilities::read_only(),
};

/// All Azure views exposed to the generic TUI table renderer.
pub const AZURE_VIEWS: &[ViewSpec] = &[
    ARG_VIEW,
    containerapps::CONTAINER_APP_VIEW,
    postgres::POSTGRES_VIEW,
];

/// TabularRow wrapper over a ResourceLocator returned by Azure Resource Graph.
#[derive(Debug, Clone)]
pub struct AzureFleetRow(pub ResourceLocator);

impl TabularRow for AzureFleetRow {
    fn resource_id(&self) -> ResourceId {
        ResourceId::for_provider(
            CloudProvider::Azure,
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

/// Object-safe Azure backend registered with kctl-tui and kctl-cli.
pub struct AzureBackend {
    client: Arc<AzureClient>,
    exclude_subscriptions: Vec<String>,
}

impl AzureBackend {
    /// Construct a new AzureBackend.
    pub fn new(client: Arc<AzureClient>, exclude_subscriptions: Vec<String>) -> Self {
        Self {
            client,
            exclude_subscriptions,
        }
    }

    /// Access the underlying AzureClient.
    pub fn client(&self) -> &Arc<AzureClient> {
        &self.client
    }
}

impl ProviderBackend for AzureBackend {
    fn provider(&self) -> CloudProvider {
        CloudProvider::Azure
    }

    fn views(&self) -> &'static [ViewSpec] {
        AZURE_VIEWS
    }

    fn default_view_key(&self) -> &'static str {
        "apps"
    }

    fn resolve_scope<'a>(
        &'a self,
        query: &'a CloudScopeQuery,
    ) -> BoxFuture<'a, Result<CloudScopeTree, CloudError>> {
        Box::pin(async move {
            resolve_azure_scope(
                &self.client,
                query,
                &AzureScopeOptions {
                    exclude_subscriptions: self.exclude_subscriptions.clone(),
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
            let idx = AzureResourceGraphIndex::new(Arc::clone(&self.client));
            let opts = Discover2dOptions {
                regions: vec![],
                regional: false,
                concurrency: 16,
            };

            match view_key {
                "arg" | "resources" | "inventory" => {
                    let batch = idx
                        .search(&scope.fleet_roots, &FleetFilter::default())
                        .await?;
                    let rows: Vec<Box<dyn TabularRow>> = batch
                        .items
                        .into_iter()
                        .map(|loc| Box::new(AzureFleetRow(loc)) as Box<dyn TabularRow>)
                        .collect();
                    let warnings = batch
                        .warnings
                        .into_iter()
                        .map(|w| format!("{}: {}", w.scope, w.message))
                        .collect();
                    Ok(ViewDiscoveryBatch {
                        rows,
                        scanned_targets: scope.scan_targets(&[]),
                        warnings,
                    })
                }
                "apps" | "aca" | "containerapps" => {
                    let filter = FleetFilter {
                        resource_types: vec!["microsoft.app/containerapps".into()],
                        ..FleetFilter::default()
                    };
                    let res =
                        two_stage_discover_2d(scope, Some(&idx), &filter, &opts, None, |target| {
                            let c = Arc::clone(&self.client);
                            async move {
                                containerapps::list_container_apps(&c, &target.account, None).await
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
                "postgres" | "pg" | "psql" => {
                    let filter = FleetFilter {
                        resource_types: vec!["microsoft.dbforpostgresql/flexibleservers".into()],
                        ..FleetFilter::default()
                    };
                    let res =
                        two_stage_discover_2d(scope, Some(&idx), &filter, &opts, None, |target| {
                            let c = Arc::clone(&self.client);
                            async move {
                                postgres::list_postgres_servers(&c, &target.account, None).await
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
                    CloudProvider::Azure,
                    format!("unknown Azure view: {other}"),
                )),
            }
        })
    }

    fn inspect_raw<'a>(&'a self, id: &'a ResourceId) -> BoxFuture<'a, Result<Value, CloudError>> {
        Box::pin(async move {
            let api_ver = match id.service.as_str() {
                "apps" => "2024-03-01",
                "postgres" => "2023-12-01-preview",
                _ => "2021-04-01",
            };
            self.client.get_json(&id.full_name, Some(api_ver)).await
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

    async fn test_backend(uri: &str) -> AzureBackend {
        let http = build_http_client(CloudProvider::Azure, &HttpPoolOptions::default())
            .await
            .unwrap();
        let client = Arc::new(AzureClient::with_endpoint(
            http.clone(),
            AzureTokenProvider::static_token(http, "tok"),
            uri,
            None,
        ));
        AzureBackend::new(client, Vec::new())
    }

    #[tokio::test]
    async fn azure_backend_metadata_scope_discover_and_inspect() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(
                "/subscriptions/sub-1/providers/Microsoft.App/containerApps",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": [{
                    "id": "/subscriptions/sub-1/resourceGroups/rg-a/providers/Microsoft.App/containerApps/api",
                    "name": "api",
                    "location": "eastus",
                    "properties": {
                        "provisioningState": "Succeeded",
                        "latestRevisionName": "api--v1",
                        "configuration": { "ingress": { "fqdn": "api.eastus.azurecontainerapps.io", "external": true } },
                        "template": { "scale": { "minReplicas": 1, "maxReplicas": 5 } }
                    }
                }]
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path(
                "/subscriptions/sub-1/providers/Microsoft.DBforPostgreSQL/flexibleServers",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": [{
                    "id": "/subscriptions/sub-1/resourceGroups/rg-a/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg-1",
                    "name": "pg-1",
                    "location": "eastus",
                    "sku": { "name": "Standard_B2s", "tier": "Burstable" },
                    "properties": {
                        "version": "16",
                        "state": "Ready",
                        "storage": { "storageSizeGB": 64 },
                        "highAvailability": { "mode": "Disabled" }
                    }
                }]
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path(
                "/subscriptions/sub-1/resourceGroups/rg-a/providers/Microsoft.App/containerApps/api",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "api",
                "location": "eastus"
            })))
            .mount(&server)
            .await;

        let backend = test_backend(&server.uri()).await;
        assert_eq!(backend.provider(), CloudProvider::Azure);
        assert_eq!(backend.default_view_key(), "apps");
        assert_eq!(backend.views().len(), 3);
        let _ = backend.client();

        let tree = backend
            .resolve_scope(&CloudScopeQuery {
                provider: Some(CloudProvider::Azure),
                roots: vec![kctl_cloud::ScopeRoot::Unit("sub-1".into())],
                regions: Vec::new(),
                env_mode: None,
                recursive: false,
                accessible: false,
            })
            .await
            .unwrap();
        assert_eq!(tree.accounts.len(), 1);

        let apps_batch = backend.discover_view("apps", &tree).await.unwrap();
        assert_eq!(apps_batch.rows.len(), 1);

        let pg_batch = backend.discover_view("postgres", &tree).await.unwrap();
        assert_eq!(pg_batch.rows.len(), 1);

        assert!(backend.discover_view("unknown", &tree).await.is_err());

        let id = ResourceId::for_provider(
            CloudProvider::Azure,
            "apps",
            "sub-1",
            "eastus",
            "api",
            "/subscriptions/sub-1/resourceGroups/rg-a/providers/Microsoft.App/containerApps/api",
        );
        let raw = backend.inspect_raw(&id).await.unwrap();
        assert_eq!(raw["name"], "api");
    }
}
