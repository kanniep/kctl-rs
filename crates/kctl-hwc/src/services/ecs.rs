//! Huawei Cloud ECS (Elastic Cloud Server) discovery + dry-run/apply lifecycle mutations.

use std::borrow::Cow;

use kctl_cloud::{
    ChangeDisposition, CloudError, CloudProvider, ColumnSpec, ColumnWidth, FieldDiff,
    PlannedChange, ResourceId, TabularRow, ViewCapabilities, ViewSpec,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client::HwcClient;

/// Column definitions for HWC ECS views.
pub const ECS_COLUMNS: &[ColumnSpec] = &[
    ColumnSpec::col("ep", "EP", ColumnWidth::Fixed(12), false),
    ColumnSpec::col("region", "REGION", ColumnWidth::Fixed(16), false),
    ColumnSpec::col("id", "INSTANCE ID", ColumnWidth::Fixed(20), false),
    ColumnSpec::col("name", "NAME", ColumnWidth::Min(20), false),
    ColumnSpec::col("flavor", "FLAVOR", ColumnWidth::Fixed(14), false),
    ColumnSpec::col("status", "STATUS", ColumnWidth::Fixed(10), false),
    ColumnSpec::col("az", "AZ", ColumnWidth::Fixed(16), true),
];

/// Declarative ViewSpec for HWC ECS servers.
pub const ECS_VIEW: ViewSpec = ViewSpec {
    provider: CloudProvider::Hwc,
    key: "ecs",
    label: "ECS Instances",
    aliases: &["servers", "vm"],
    columns: ECS_COLUMNS,
    capabilities: ViewCapabilities {
        discover: true,
        mutate: true,
        logs: false,
        metrics: false,
        explain: false,
        investigate: false,
    },
};

/// Lifecycle action for an HWC ECS server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcsAction {
    Start,
    Stop,
    Reboot,
}

impl EcsAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Reboot => "reboot",
        }
    }
}

/// Tabular row for an HWC ECS instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EcsServerRow {
    pub id: String,
    pub enterprise_project_id: String,
    pub project_id: String,
    pub region: String,
    pub name: String,
    pub flavor: String,
    pub status: String,
    pub az: String,
    #[serde(skip)]
    pub raw: Value,
}

impl TabularRow for EcsServerRow {
    fn resource_id(&self) -> ResourceId {
        ResourceId::for_provider(
            CloudProvider::Hwc,
            "ecs",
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
            "id" => Cow::Borrowed(&self.id),
            "name" => Cow::Borrowed(&self.name),
            "flavor" => Cow::Borrowed(&self.flavor),
            "status" => Cow::Borrowed(&self.status),
            "az" => Cow::Borrowed(&self.az),
            _ => Cow::Borrowed("-"),
        }
    }

    fn raw(&self) -> &Value {
        &self.raw
    }
}

#[derive(Deserialize)]
struct EcsListResponse {
    #[serde(default)]
    servers: Vec<Value>,
}

/// List HWC ECS servers in a region (optionally filtered by Enterprise Project ID).
pub async fn list_ecs_servers(
    client: &HwcClient,
    region: &str,
    project_id: &str,
    enterprise_project_id: Option<&str>,
) -> Result<Vec<EcsServerRow>, CloudError> {
    let path = format!("/v1/{project_id}/cloudservers/detail");
    let mut query = vec![("limit".to_string(), "100".to_string())];
    if let Some(ep) = enterprise_project_id.filter(|s| !s.is_empty()) {
        query.push(("enterprise_project_id".to_string(), ep.to_string()));
    }
    let resp: EcsListResponse = client.get_json("ecs", Some(region), &path, &query).await?;
    let mut out = Vec::with_capacity(resp.servers.len());
    for raw in resp.servers {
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
        let flavor = raw
            .pointer("/flavor/id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let az = raw
            .get("OS-EXT-AZ:availability_zone")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let ep = raw
            .get("enterprise_project_id")
            .and_then(Value::as_str)
            .unwrap_or("0")
            .to_string();
        out.push(EcsServerRow {
            id,
            enterprise_project_id: ep,
            project_id: project_id.to_string(),
            region: region.to_string(),
            name,
            flavor,
            status,
            az,
            raw,
        });
    }
    Ok(out)
}

/// Compute dry-run PlannedChange diffs for an ECS lifecycle action.
pub fn plan_ecs_action(rows: &[EcsServerRow], action: EcsAction) -> Vec<PlannedChange> {
    let desired = match action {
        EcsAction::Start => "ACTIVE",
        EcsAction::Stop => "SHUTOFF",
        EcsAction::Reboot => "REBOOTING",
    };
    rows.iter()
        .map(|row| {
            let same = match action {
                EcsAction::Start => row.status.eq_ignore_ascii_case("ACTIVE"),
                EcsAction::Stop => row.status.eq_ignore_ascii_case("SHUTOFF"),
                EcsAction::Reboot => false,
            };
            let fields = if same {
                Vec::new()
            } else {
                vec![FieldDiff {
                    field: "status".into(),
                    before: row.status.clone(),
                    after: desired.into(),
                }]
            };
            PlannedChange {
                resource_id: row.resource_id(),
                action: action.as_str().into(),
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

#[derive(Deserialize)]
struct JobIdResp {
    #[serde(default)]
    job_id: String,
}

/// Apply an ECS lifecycle action (start/stop/reboot) and return the async job_id.
pub async fn apply_ecs_action(
    client: &HwcClient,
    region: &str,
    project_id: &str,
    server_id: &str,
    action: EcsAction,
) -> Result<String, CloudError> {
    let path = format!("/v1/{project_id}/cloudservers/action");
    let body = match action {
        EcsAction::Start => serde_json::json!({
            "os-start": { "servers": [{ "id": server_id }] }
        }),
        EcsAction::Stop => serde_json::json!({
            "os-stop": { "type": "SOFT", "servers": [{ "id": server_id }] }
        }),
        EcsAction::Reboot => serde_json::json!({
            "reboot": { "type": "SOFT", "servers": [{ "id": server_id }] }
        }),
    };
    let resp: JobIdResp = client.post_json("ecs", Some(region), &path, &body).await?;
    Ok(resp.job_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{HwcAuthMode, HwcAuthProvider};
    use kctl_cloud::http_pool::{HttpPoolOptions, build_http_client};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn lists_and_plans_ecs_actions() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/proj-1/cloudservers/detail"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "servers": [{
                    "id": "srv-1",
                    "name": "app-01",
                    "status": "ACTIVE",
                    "flavor": { "id": "c7.large.2" },
                    "OS-EXT-AZ:availability_zone": "ap-southeast-3a",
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

        let rows = list_ecs_servers(&client, "ap-southeast-3", "proj-1", None)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].cell("flavor"), "c7.large.2");

        let stop_plan = plan_ecs_action(&rows, EcsAction::Stop);
        assert_eq!(stop_plan[0].disposition, ChangeDisposition::WillChange);
        let start_plan = plan_ecs_action(&rows, EcsAction::Start);
        assert_eq!(start_plan[0].disposition, ChangeDisposition::Unchanged);
    }
}
