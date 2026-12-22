//! Azure Database for PostgreSQL Flexible Server discovery + dry-run/apply maintenance window mutation.

use std::borrow::Cow;
use std::collections::BTreeMap;

use kctl_cloud::{
    ChangeDisposition, CloudError, CloudProvider, ColumnSpec, ColumnWidth, FieldDiff,
    PlannedChange, ResourceId, TabularRow, ViewCapabilities, ViewSpec,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client::AzureClient;

const PG_API_VERSION: &str = "2023-12-01-preview";

/// Column definitions for Azure PostgreSQL Flexible Server views.
pub const POSTGRES_COLUMNS: &[ColumnSpec] = &[
    ColumnSpec::col("sub", "SUBSCRIPTION", ColumnWidth::Fixed(14), false),
    ColumnSpec::col("rg", "RESOURCE GROUP", ColumnWidth::Fixed(16), false),
    ColumnSpec::col("name", "NAME", ColumnWidth::Min(20), false),
    ColumnSpec::col("location", "LOCATION", ColumnWidth::Fixed(14), false),
    ColumnSpec::col("version", "VER", ColumnWidth::Fixed(6), false),
    ColumnSpec::col("sku", "SKU", ColumnWidth::Fixed(18), false),
    ColumnSpec::col("state", "STATE", ColumnWidth::Fixed(10), false),
    ColumnSpec::col("maint", "MAINTENANCE", ColumnWidth::Fixed(14), false),
];

/// Declarative ViewSpec for Azure PostgreSQL Flexible Servers.
pub const POSTGRES_VIEW: ViewSpec = ViewSpec {
    provider: CloudProvider::Azure,
    key: "postgres",
    label: "PostgreSQL Flexible",
    aliases: &["pg", "psql"],
    columns: POSTGRES_COLUMNS,
    capabilities: ViewCapabilities {
        discover: true,
        mutate: true,
        logs: false,
        metrics: false,
        explain: false,
        investigate: false,
    },
};

/// Tabular row for an Azure PostgreSQL Flexible Server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostgresServerRow {
    pub id: String,
    pub subscription_id: String,
    pub resource_group: String,
    pub name: String,
    pub location: String,
    pub version: String,
    pub sku: String,
    pub state: String,
    pub maintenance_window: String,
    pub tags: BTreeMap<String, String>,
    #[serde(skip)]
    pub raw: Value,
}

impl TabularRow for PostgresServerRow {
    fn resource_id(&self) -> ResourceId {
        ResourceId::for_provider(
            CloudProvider::Azure,
            "postgres",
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
            "version" => Cow::Borrowed(&self.version),
            "sku" => Cow::Borrowed(&self.sku),
            "state" => Cow::Borrowed(&self.state),
            "maint" => Cow::Borrowed(&self.maintenance_window),
            _ => Cow::Borrowed("-"),
        }
    }

    fn raw(&self) -> &Value {
        &self.raw
    }
}

#[derive(Deserialize)]
struct ArmPgServer {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    location: String,
    #[serde(default)]
    sku: Option<ArmSku>,
    #[serde(default)]
    tags: Option<BTreeMap<String, String>>,
    #[serde(default)]
    properties: ArmPgProps,
}

#[derive(Deserialize)]
struct ArmSku {
    #[serde(default)]
    name: String,
}

#[derive(Default, Deserialize)]
struct ArmPgProps {
    #[serde(default)]
    version: String,
    #[serde(default)]
    state: String,
    #[serde(rename = "maintenanceWindow", default)]
    maintenance_window: Option<ArmMaintWindow>,
}

#[derive(Deserialize)]
struct ArmMaintWindow {
    #[serde(rename = "customWindow", default)]
    custom_window: String,
    #[serde(rename = "dayOfWeek", default)]
    day_of_week: u8,
    #[serde(rename = "startHour", default)]
    start_hour: u8,
    #[serde(rename = "startMinute", default)]
    start_minute: u8,
}

fn day_name(d: u8) -> &'static str {
    match d {
        0 => "Sun",
        1 => "Mon",
        2 => "Tue",
        3 => "Wed",
        4 => "Thu",
        5 => "Fri",
        6 => "Sat",
        _ => "?",
    }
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

/// List Azure PostgreSQL Flexible Servers in a subscription.
pub async fn list_postgres_servers(
    client: &AzureClient,
    subscription_id: &str,
    resource_group: Option<&str>,
) -> Result<Vec<PostgresServerRow>, CloudError> {
    let path = match resource_group.filter(|s| !s.is_empty()) {
        Some(rg) => format!(
            "/subscriptions/{subscription_id}/resourceGroups/{rg}/providers/Microsoft.DBforPostgreSQL/flexibleServers"
        ),
        None => format!(
            "/subscriptions/{subscription_id}/providers/Microsoft.DBforPostgreSQL/flexibleServers"
        ),
    };
    let raw_items: Vec<Value> = client.get_all_pages(&path, PG_API_VERSION).await?;
    let mut out = Vec::with_capacity(raw_items.len());
    for raw in raw_items {
        let s: ArmPgServer = serde_json::from_value(raw.clone()).map_err(|e| {
            CloudError::transport(CloudProvider::Azure, format!("decode PostgresServer: {e}"))
        })?;
        let rg = extract_rg_from_id(&s.id);
        let maint = match s.properties.maintenance_window {
            Some(mw) if mw.custom_window.eq_ignore_ascii_case("Enabled") => format!(
                "{} {:02}:{:02}",
                day_name(mw.day_of_week),
                mw.start_hour,
                mw.start_minute
            ),
            _ => "system".into(),
        };
        out.push(PostgresServerRow {
            id: s.id,
            subscription_id: subscription_id.to_string(),
            resource_group: rg,
            name: s.name,
            location: s.location,
            version: s.properties.version,
            sku: s.sku.map(|k| k.name).unwrap_or_default(),
            state: s.properties.state,
            maintenance_window: maint,
            tags: s.tags.unwrap_or_default(),
            raw,
        });
    }
    Ok(out)
}

/// Compute dry-run PlannedChange diffs for PostgreSQL maintenance windows.
pub fn plan_postgres_maintenance(
    rows: &[PostgresServerRow],
    day_of_week: u8,
    start_hour: u8,
    start_minute: u8,
) -> Vec<PlannedChange> {
    let desired = format!(
        "{} {:02}:{:02}",
        day_name(day_of_week),
        start_hour,
        start_minute
    );
    rows.iter()
        .map(|row| {
            let same = row.maintenance_window == desired;
            let fields = if same {
                Vec::new()
            } else {
                vec![FieldDiff {
                    field: "maintenanceWindow".into(),
                    before: row.maintenance_window.clone(),
                    after: desired.clone(),
                }]
            };
            PlannedChange {
                resource_id: row.resource_id(),
                action: "set-maintenance".into(),
                disposition: if same {
                    ChangeDisposition::Unchanged
                } else {
                    ChangeDisposition::WillChange
                },
                fields,
            }
        })
        .collect()
}

/// Apply a maintenance window update to a PostgreSQL Flexible Server via ARM PATCH.
pub async fn apply_postgres_maintenance(
    client: &AzureClient,
    resource_id: &str,
    day_of_week: u8,
    start_hour: u8,
    start_minute: u8,
) -> Result<(), CloudError> {
    let body = serde_json::json!({
        "properties": {
            "maintenanceWindow": {
                "customWindow": "Enabled",
                "dayOfWeek": day_of_week,
                "startHour": start_hour,
                "startMinute": start_minute
            }
        }
    });
    client
        .patch_raw(resource_id, Some(PG_API_VERSION), &body)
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
    async fn lists_and_plans_postgres_maintenance() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(
                "/subscriptions/sub-1/providers/Microsoft.DBforPostgreSQL/flexibleServers",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "value": [{
                    "id": "/subscriptions/sub-1/resourceGroups/rg-db/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg-1",
                    "name": "pg-1",
                    "location": "eastus",
                    "sku": { "name": "Standard_D2ds_v4" },
                    "properties": {
                        "version": "16",
                        "state": "Ready",
                        "maintenanceWindow": {
                            "customWindow": "Enabled",
                            "dayOfWeek": 0,
                            "startHour": 2,
                            "startMinute": 0
                        }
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

        let servers = list_postgres_servers(&client, "sub-1", None).await.unwrap();
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].cell("maint"), "Sun 02:00");
        assert_eq!(servers[0].cell("version"), "16");

        let changes = plan_postgres_maintenance(&servers, 6, 3, 30);
        assert_eq!(changes[0].disposition, ChangeDisposition::WillChange);
        let noop = plan_postgres_maintenance(&servers, 0, 2, 0);
        assert_eq!(noop[0].disposition, ChangeDisposition::Unchanged);
    }
}
