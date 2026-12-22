//! Huawei Cloud RDS discovery + dry-run/apply maintenance window mutation.

use std::borrow::Cow;

use kctl_cloud::{
    ChangeDisposition, CloudError, CloudProvider, ColumnSpec, ColumnWidth, FieldDiff,
    PlannedChange, ResourceId, TabularRow, ViewCapabilities, ViewSpec,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client::HwcClient;

/// Column definitions for HWC RDS views.
pub const RDS_COLUMNS: &[ColumnSpec] = &[
    ColumnSpec::col("ep", "EP", ColumnWidth::Fixed(12), false),
    ColumnSpec::col("region", "REGION", ColumnWidth::Fixed(16), false),
    ColumnSpec::col("name", "NAME", ColumnWidth::Min(20), false),
    ColumnSpec::col("engine", "ENGINE", ColumnWidth::Fixed(14), false),
    ColumnSpec::col("flavor", "FLAVOR", ColumnWidth::Fixed(20), false),
    ColumnSpec::col("status", "STATUS", ColumnWidth::Fixed(10), false),
    ColumnSpec::col("maint", "MAINTENANCE", ColumnWidth::Fixed(14), false),
];

/// Declarative ViewSpec for HWC RDS instances.
pub const RDS_VIEW: ViewSpec = ViewSpec {
    provider: CloudProvider::Hwc,
    key: "rds",
    label: "RDS Instances",
    aliases: &["db", "sql"],
    columns: RDS_COLUMNS,
    capabilities: ViewCapabilities {
        discover: true,
        mutate: true,
        logs: false,
        metrics: false,
        explain: false,
        investigate: false,
    },
};

/// Tabular row for an HWC RDS instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HwcRdsRow {
    pub id: String,
    pub enterprise_project_id: String,
    pub project_id: String,
    pub region: String,
    pub name: String,
    pub engine: String,
    pub flavor: String,
    pub status: String,
    pub maintenance_window: String,
    #[serde(skip)]
    pub raw: Value,
}

impl TabularRow for HwcRdsRow {
    fn resource_id(&self) -> ResourceId {
        ResourceId::for_provider(
            CloudProvider::Hwc,
            "rds",
            &self.enterprise_project_id,
            &self.region,
            &self.name,
            &self.id,
        )
    }

    fn cell(&self, col_key: &str) -> Cow<'_, str> {
        match col_key {
            "ep" => Cow::Borrowed(&self.enterprise_project_id),
            "region" => Cow::Borrowed(&self.region),
            "name" => Cow::Borrowed(&self.name),
            "engine" => Cow::Borrowed(&self.engine),
            "flavor" => Cow::Borrowed(&self.flavor),
            "status" => Cow::Borrowed(&self.status),
            "maint" => Cow::Borrowed(&self.maintenance_window),
            _ => Cow::Borrowed("-"),
        }
    }

    fn raw(&self) -> &Value {
        &self.raw
    }
}

#[derive(Deserialize)]
struct RdsListResponse {
    #[serde(default)]
    instances: Vec<Value>,
}

/// List HWC RDS instances in a region.
pub async fn list_rds_instances(
    client: &HwcClient,
    region: &str,
    project_id: &str,
) -> Result<Vec<HwcRdsRow>, CloudError> {
    let path = format!("/v3/{project_id}/instances");
    let resp: RdsListResponse = client
        .get_json(
            "rds",
            Some(region),
            &path,
            &[("limit".into(), "100".into())],
        )
        .await?;
    let mut out = Vec::with_capacity(resp.instances.len());
    for raw in resp.instances {
        let id = raw
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let name = raw
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let status = raw
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let ds_type = raw
            .pointer("/datastore/type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let ds_ver = raw
            .pointer("/datastore/version")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let engine = if ds_ver.is_empty() {
            ds_type.to_string()
        } else {
            format!("{ds_type} {ds_ver}")
        };
        let flavor = raw
            .get("flavor_ref")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let maint = raw
            .get("maintenance_window")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let ep = raw
            .get("enterprise_project_id")
            .and_then(Value::as_str)
            .unwrap_or("0")
            .to_string();
        out.push(HwcRdsRow {
            id,
            enterprise_project_id: ep,
            project_id: project_id.to_string(),
            region: region.to_string(),
            name,
            engine,
            flavor,
            status,
            maintenance_window: maint,
            raw,
        });
    }
    Ok(out)
}

/// Compute dry-run PlannedChange diffs for HWC RDS maintenance windows (format e.g. "02:00-06:00").
pub fn plan_rds_maintenance(
    rows: &[HwcRdsRow],
    start_time: &str,
    end_time: &str,
) -> Vec<PlannedChange> {
    let desired = format!("{start_time}-{end_time}");
    rows.iter()
        .map(|row| {
            let same = row.maintenance_window == desired;
            let fields = if same {
                Vec::new()
            } else {
                vec![FieldDiff {
                    field: "maintenance_window".into(),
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

/// Apply a maintenance window update to an HWC RDS instance via PUT /v3/{project_id}/instances/{id}/ops-window.
pub async fn apply_rds_maintenance(
    client: &HwcClient,
    region: &str,
    project_id: &str,
    instance_id: &str,
    start_time: &str,
    end_time: &str,
) -> Result<(), CloudError> {
    let path = format!("/v3/{project_id}/instances/{instance_id}/ops-window");
    let body = serde_json::json!({
        "start_time": start_time,
        "end_time": end_time
    });
    let _: Value = client.put_json("rds", Some(region), &path, &body).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{HwcAuthMode, HwcAuthProvider};
    use kctl_cloud::http_pool::{HttpPoolOptions, build_http_client};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn lists_and_plans_hwc_rds_maintenance() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v3/proj-1/instances"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "instances": [{
                    "id": "rds-1",
                    "name": "pg-main",
                    "status": "ACTIVE",
                    "datastore": { "type": "PostgreSQL", "version": "15" },
                    "flavor_ref": "rds.pg.n1.large.2",
                    "maintenance_window": "18:00-22:00",
                    "enterprise_project_id": "0"
                }]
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
        let client = HwcClient::with_endpoint(http, auth, server.uri(), None);

        let rows = list_rds_instances(&client, "ap-southeast-3", "proj-1")
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].cell("engine"), "PostgreSQL 15");
        assert_eq!(rows[0].cell("maint"), "18:00-22:00");

        let plan = plan_rds_maintenance(&rows, "02:00", "06:00");
        assert_eq!(plan[0].disposition, ChangeDisposition::WillChange);
        let noop = plan_rds_maintenance(&rows, "18:00", "22:00");
        assert_eq!(noop[0].disposition, ChangeDisposition::Unchanged);
    }
}
