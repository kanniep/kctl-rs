//! Azure Container Apps discovery + dry-run/apply scaling mutations.

use std::borrow::Cow;
use std::collections::BTreeMap;

use kctl_cloud::{
    ChangeDisposition, CloudError, CloudProvider, ColumnSpec, ColumnWidth, FieldDiff,
    PlannedChange, ResourceId, TabularRow, ViewCapabilities, ViewSpec,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client::AzureClient;

const CONTAINER_APPS_API_VERSION: &str = "2024-03-01";

/// Column definitions for Azure Container Apps views.
pub const CONTAINER_APP_COLUMNS: &[ColumnSpec] = &[
    ColumnSpec::col("sub", "SUBSCRIPTION", ColumnWidth::Fixed(14), false),
    ColumnSpec::col("rg", "RESOURCE GROUP", ColumnWidth::Fixed(16), false),
    ColumnSpec::col("name", "NAME", ColumnWidth::Min(20), false),
    ColumnSpec::col("location", "LOCATION", ColumnWidth::Fixed(14), false),
    ColumnSpec::col("state", "STATE", ColumnWidth::Fixed(12), false),
    ColumnSpec::col("replicas", "MIN/MAX", ColumnWidth::Fixed(9), false),
    ColumnSpec::col("fqdn", "FQDN", ColumnWidth::Min(28), true),
];

/// Declarative ViewSpec for Azure Container Apps.
pub const CONTAINER_APP_VIEW: ViewSpec = ViewSpec {
    provider: CloudProvider::Azure,
    key: "apps",
    label: "Container Apps",
    aliases: &["aca", "containerapps"],
    columns: CONTAINER_APP_COLUMNS,
    capabilities: ViewCapabilities {
        discover: true,
        mutate: true,
        logs: false,
        metrics: false,
        explain: false,
        investigate: false,
    },
};

/// Tabular row for an Azure Container App.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerAppRow {
    pub id: String,
    pub subscription_id: String,
    pub resource_group: String,
    pub name: String,
    pub location: String,
    pub provisioning_state: String,
    pub latest_revision: String,
    pub min_replicas: Option<u32>,
    pub max_replicas: Option<u32>,
    pub fqdn: String,
    pub tags: BTreeMap<String, String>,
    #[serde(skip)]
    pub raw: Value,
}

impl TabularRow for ContainerAppRow {
    fn resource_id(&self) -> ResourceId {
        ResourceId::for_provider(
            CloudProvider::Azure,
            "apps",
            &self.subscription_id,
            &self.location,
            &self.name,
            &self.id,
        )
    }

    fn cell(&self, col_key: &str) -> Cow<'_, str> {
        match col_key {
            "sub" => Cow::Borrowed(&self.subscription_id),
            "rg" => Cow::Borrowed(&self.resource_group),
            "name" => Cow::Borrowed(&self.name),
            "location" => Cow::Borrowed(&self.location),
            "state" => Cow::Borrowed(&self.provisioning_state),
            "replicas" => Cow::Owned(format!(
                "{}/{}",
                self.min_replicas
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".into()),
                self.max_replicas
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".into()),
            )),
            "fqdn" => Cow::Borrowed(&self.fqdn),
            _ => Cow::Borrowed("-"),
        }
    }

    fn raw(&self) -> &Value {
        &self.raw
    }
}

#[derive(Deserialize)]
struct ArmContainerApp {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    location: String,
    #[serde(default)]
    tags: Option<BTreeMap<String, String>>,
    #[serde(default)]
    properties: ArmContainerAppProps,
}

#[derive(Default, Deserialize)]
struct ArmContainerAppProps {
    #[serde(rename = "provisioningState", default)]
    provisioning_state: String,
    #[serde(rename = "latestReadyRevisionName", default)]
    latest_ready_revision_name: String,
    #[serde(default)]
    configuration: Option<ArmAppConfig>,
    #[serde(default)]
    template: Option<ArmAppTemplate>,
}

#[derive(Deserialize)]
struct ArmAppConfig {
    #[serde(default)]
    ingress: Option<ArmAppIngress>,
}

#[derive(Deserialize)]
struct ArmAppIngress {
    #[serde(default)]
    fqdn: String,
}

#[derive(Deserialize)]
struct ArmAppTemplate {
    #[serde(default)]
    scale: Option<ArmAppScale>,
}

#[derive(Deserialize)]
struct ArmAppScale {
    #[serde(rename = "minReplicas", default)]
    min_replicas: Option<u32>,
    #[serde(rename = "maxReplicas", default)]
    max_replicas: Option<u32>,
}

fn extract_rg_from_id(id: &str) -> String {
    let parts: Vec<&str> = id.split('/').collect();
    for w in parts.windows(2) {
        if w[0].eq_ignore_ascii_case("resourceGroups") {
            return w[1].to_string();
        }
    }
    String::new()
}

/// List Azure Container Apps in a subscription (optionally scoped to a resource group).
pub async fn list_container_apps(
    client: &AzureClient,
    subscription_id: &str,
    resource_group: Option<&str>,
) -> Result<Vec<ContainerAppRow>, CloudError> {
    let path = match resource_group.filter(|s| !s.is_empty()) {
        Some(rg) => format!(
            "/subscriptions/{subscription_id}/resourceGroups/{rg}/providers/Microsoft.App/containerApps"
        ),
        None => format!("/subscriptions/{subscription_id}/providers/Microsoft.App/containerApps"),
    };
    let raw_items: Vec<Value> = client
        .get_all_pages(&path, CONTAINER_APPS_API_VERSION)
        .await?;
    let mut out = Vec::with_capacity(raw_items.len());
    for raw in raw_items {
        let a: ArmContainerApp = serde_json::from_value(raw.clone()).map_err(|e| {
            CloudError::transport(CloudProvider::Azure, format!("decode ContainerApp: {e}"))
        })?;
        let rg = extract_rg_from_id(&a.id);
        let fqdn = a
            .properties
            .configuration
            .and_then(|c| c.ingress)
            .map(|i| i.fqdn)
            .unwrap_or_default();
        let scale = a.properties.template.and_then(|t| t.scale);
        out.push(ContainerAppRow {
            id: a.id,
            subscription_id: subscription_id.to_string(),
            resource_group: rg,
            name: a.name,
            location: a.location,
            provisioning_state: a.properties.provisioning_state,
            latest_revision: a.properties.latest_ready_revision_name,
            min_replicas: scale.as_ref().and_then(|s| s.min_replicas),
            max_replicas: scale.as_ref().and_then(|s| s.max_replicas),
            fqdn,
            tags: a.tags.unwrap_or_default(),
            raw,
        });
    }
    Ok(out)
}

/// Compute dry-run PlannedChange diffs for scaling Container Apps.
pub fn plan_scale_container_apps(
    rows: &[ContainerAppRow],
    min_replicas: u32,
    max_replicas: u32,
) -> Vec<PlannedChange> {
    rows.iter()
        .map(|row| {
            let mut fields = Vec::new();
            if row.min_replicas != Some(min_replicas) {
                fields.push(FieldDiff {
                    field: "minReplicas".into(),
                    before: row
                        .min_replicas
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "unset".into()),
                    after: min_replicas.to_string(),
                });
            }
            if row.max_replicas != Some(max_replicas) {
                fields.push(FieldDiff {
                    field: "maxReplicas".into(),
                    before: row
                        .max_replicas
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "unset".into()),
                    after: max_replicas.to_string(),
                });
            }
            let disposition = if fields.is_empty() {
                ChangeDisposition::Unchanged
            } else {
                ChangeDisposition::WillChange
            };
            PlannedChange {
                resource_id: row.resource_id(),
                action: "scale".into(),
                disposition,
                fields,
            }
        })
        .collect()
}

/// Apply a Container App scale mutation via ARM PATCH.
pub async fn apply_scale_container_app(
    client: &AzureClient,
    resource_id: &str,
    min_replicas: u32,
    max_replicas: u32,
) -> Result<(), CloudError> {
    let body = serde_json::json!({
        "properties": {
            "template": {
                "scale": {
                    "minReplicas": min_replicas,
                    "maxReplicas": max_replicas
                }
            }
        }
    });
    client
        .patch_raw(resource_id, Some(CONTAINER_APPS_API_VERSION), &body)
        .await?;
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
    async fn lists_and_plans_container_apps_scale() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(
                "/subscriptions/sub-1/providers/Microsoft.App/containerApps",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": [{
                    "id": "/subscriptions/sub-1/resourceGroups/rg-app/providers/Microsoft.App/containerApps/api",
                    "name": "api",
                    "location": "eastus",
                    "properties": {
                        "provisioningState": "Succeeded",
                        "latestReadyRevisionName": "api--v1",
                        "configuration": { "ingress": { "fqdn": "api.example.azurecontainerapps.io" } },
                        "template": { "scale": { "minReplicas": 1, "maxReplicas": 5 } }
                    }
                }]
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

        let apps = list_container_apps(&client, "sub-1", None).await.unwrap();
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].resource_group, "rg-app");
        assert_eq!(apps[0].cell("replicas"), "1/5");

        let changes = plan_scale_container_apps(&apps, 2, 10);
        assert_eq!(changes[0].disposition, ChangeDisposition::WillChange);
        let noop = plan_scale_container_apps(&apps, 1, 5);
        assert_eq!(noop[0].disposition, ChangeDisposition::Unchanged);
    }
}
