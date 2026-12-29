//! AWS EC2 service adapter: `DescribeInstances` (`ec2Query` XML),
//! [TabularRow], and dry-run/apply lifecycle mutations (`start | stop | reboot`).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::time::Instant;

use futures::stream::{self, StreamExt};
use kctl_cloud::{
    BatchMutationReport, ChangeDisposition, CloudError, CloudProvider, ColumnSpec, ColumnWidth,
    FieldDiff, PlannedChange, ResourceId, ScanTarget, SortVal, TabularRow, TimingStats,
    ViewCapabilities, ViewSpec,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::client::AwsClient;

pub const EC2_COLUMNS: &[ColumnSpec] = &[
    ColumnSpec::col("account", "ACCOUNT", ColumnWidth::Fixed(14), false),
    ColumnSpec::col("region", "REGION", ColumnWidth::Fixed(16), false),
    ColumnSpec::col("id", "INSTANCE ID", ColumnWidth::Fixed(21), false),
    ColumnSpec::col("name", "NAME", ColumnWidth::Min(16), false),
    ColumnSpec::col("type", "TYPE", ColumnWidth::Fixed(14), false),
    ColumnSpec::col("state", "STATE", ColumnWidth::Fixed(12), false),
    ColumnSpec::col("az", "AZ", ColumnWidth::Fixed(16), true),
    ColumnSpec::col("ip", "PRIVATE IP", ColumnWidth::Fixed(16), true),
    ColumnSpec::extra("tags", "TAGS", ColumnWidth::Min(16)),
];

pub const EC2_VIEW: ViewSpec = ViewSpec {
    provider: CloudProvider::Aws,
    key: "ec2",
    label: "EC2 Instances",
    aliases: &["instances", "vm"],
    columns: EC2_COLUMNS,
    capabilities: ViewCapabilities {
        discover: true,
        mutate: true,
        logs: false,
        metrics: false,
        explain: false,
        investigate: false,
    },
};

/// Normalized EC2 instance row.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ec2Instance {
    pub account: String,
    pub region: String,
    pub instance_id: String,
    pub name: String,
    pub instance_type: String,
    pub state: String,
    pub availability_zone: String,
    pub private_ip: String,
    pub tags: BTreeMap<String, String>,
    pub raw: Value,
}

impl TabularRow for Ec2Instance {
    fn resource_id(&self) -> ResourceId {
        ResourceId::for_provider(
            CloudProvider::Aws,
            "ec2",
            &self.account,
            &self.region,
            &self.instance_id,
            format!(
                "arn:aws:ec2:{}:{}:instance/{}",
                self.region, self.account, self.instance_id
            ),
        )
    }

    fn cell(&self, col_key: &str) -> Cow<'_, str> {
        match col_key {
            "account" => Cow::Borrowed(&self.account),
            "region" => Cow::Borrowed(&self.region),
            "id" => Cow::Borrowed(&self.instance_id),
            "name" => Cow::Borrowed(if self.name.is_empty() {
                "-"
            } else {
                &self.name
            }),
            "type" => Cow::Borrowed(&self.instance_type),
            "state" => Cow::Borrowed(&self.state),
            "az" => Cow::Borrowed(&self.availability_zone),
            "ip" => Cow::Borrowed(if self.private_ip.is_empty() {
                "-"
            } else {
                &self.private_ip
            }),
            "tags" => {
                if self.tags.is_empty() {
                    Cow::Borrowed("-")
                } else {
                    let s = self
                        .tags
                        .iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join(",");
                    Cow::Owned(s)
                }
            }
            _ => Cow::Borrowed("-"),
        }
    }

    fn sort_val(&self, col_key: &str) -> SortVal {
        SortVal::Text(self.cell(col_key).to_ascii_lowercase())
    }

    fn raw(&self) -> &Value {
        &self.raw
    }
}

/// Supported EC2 lifecycle actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ec2Action {
    Start,
    Stop,
    Reboot,
}

impl Ec2Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Reboot => "reboot",
        }
    }

    pub fn api_action(self) -> &'static str {
        match self {
            Self::Start => "StartInstances",
            Self::Stop => "StopInstances",
            Self::Reboot => "RebootInstances",
        }
    }

    pub fn target_state(self) -> &'static str {
        match self {
            Self::Start => "running",
            Self::Stop => "stopped",
            Self::Reboot => "rebooting",
        }
    }
}

/// List EC2 instances in a concrete `(account, region)` target.
pub async fn list_instances(
    client: &AwsClient,
    target: &ScanTarget,
) -> Result<Vec<Ec2Instance>, CloudError> {
    let region = target.region.as_deref().unwrap_or("us-east-1");
    let mut out = Vec::new();
    let mut next_token: Option<String> = None;

    loop {
        let mut params = vec![
            ("Action".to_string(), "DescribeInstances".to_string()),
            ("Version".to_string(), "2016-11-15".to_string()),
        ];
        if let Some(tok) = &next_token {
            params.push(("NextToken".to_string(), tok.clone()));
        }
        let xml = client
            .query_xml("ec2", region, &params, Some(&target.account))
            .await?;
        let (mut page, next) = parse_describe_instances_xml(&xml, &target.account, region)?;
        out.append(&mut page);
        next_token = next;
        if next_token.is_none() {
            break;
        }
    }
    Ok(out)
}

/// Parse EC2 `DescribeInstancesResponse` XML into [Ec2Instance]s and optional NextToken.
pub fn parse_describe_instances_xml(
    xml: &str,
    account: &str,
    region: &str,
) -> Result<(Vec<Ec2Instance>, Option<String>), CloudError> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| CloudError::transport(CloudProvider::Aws, format!("invalid EC2 XML: {e}")))?;
    let next_token = doc
        .root_element()
        .children()
        .find(|n| n.has_tag_name("nextToken"))
        .and_then(|n| n.text())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut instances = Vec::new();
    for res_item in doc
        .descendants()
        .filter(|n| n.has_tag_name("instancesSet"))
        .flat_map(|n| n.children().filter(|c| c.has_tag_name("item")))
    {
        let child_text = |tag: &str| -> String {
            res_item
                .children()
                .find(|n| n.has_tag_name(tag))
                .and_then(|n| n.text())
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        };
        let instance_id = child_text("instanceId");
        if instance_id.is_empty() {
            continue;
        }
        let instance_type = child_text("instanceType");
        let state = res_item
            .children()
            .find(|n| n.has_tag_name("instanceState"))
            .and_then(|s| s.children().find(|n| n.has_tag_name("name")))
            .and_then(|n| n.text())
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let availability_zone = res_item
            .children()
            .find(|n| n.has_tag_name("placement"))
            .and_then(|p| p.children().find(|n| n.has_tag_name("availabilityZone")))
            .and_then(|n| n.text())
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let private_ip = child_text("privateIpAddress");

        let mut tags = BTreeMap::new();
        if let Some(tag_set) = res_item.children().find(|n| n.has_tag_name("tagSet")) {
            for t in tag_set.children().filter(|c| c.has_tag_name("item")) {
                let k = t
                    .children()
                    .find(|n| n.has_tag_name("key"))
                    .and_then(|n| n.text())
                    .unwrap_or_default()
                    .trim();
                let v = t
                    .children()
                    .find(|n| n.has_tag_name("value"))
                    .and_then(|n| n.text())
                    .unwrap_or_default()
                    .trim();
                if !k.is_empty() {
                    tags.insert(k.to_string(), v.to_string());
                }
            }
        }
        let name = tags.get("Name").cloned().unwrap_or_default();
        let raw = json!({
            "account": account,
            "region": region,
            "instanceId": instance_id,
            "name": name,
            "instanceType": instance_type,
            "state": state,
            "availabilityZone": availability_zone,
            "privateIpAddress": private_ip,
            "tags": tags,
        });

        instances.push(Ec2Instance {
            account: account.to_string(),
            region: region.to_string(),
            instance_id,
            name,
            instance_type,
            state,
            availability_zone,
            private_ip,
            tags,
            raw,
        });
    }

    Ok((instances, next_token))
}

/// Compute dry-run [PlannedChange]s for an EC2 lifecycle action.
pub fn plan_instance_action(instances: &[Ec2Instance], action: Ec2Action) -> Vec<PlannedChange> {
    instances
        .iter()
        .map(|inst| {
            let unchanged = (action == Ec2Action::Start && inst.state == "running")
                || (action == Ec2Action::Stop && inst.state == "stopped");
            PlannedChange {
                resource_id: inst.resource_id(),
                action: format!("ec2.{}", action.as_str()),
                disposition: if unchanged {
                    ChangeDisposition::Unchanged
                } else {
                    ChangeDisposition::WillChange
                },
                fields: if unchanged {
                    vec![]
                } else {
                    vec![FieldDiff {
                        field: "state".into(),
                        before: inst.state.clone(),
                        after: action.target_state().to_string(),
                    }]
                },
            }
        })
        .collect()
}

/// Bounded concurrent fan-out for EC2 mutation writes.
const APPLY_CONCURRENCY: usize = 4;

/// Execute (or dry-run) planned EC2 lifecycle mutations.
pub async fn apply_instance_actions(
    client: &AwsClient,
    plans: &[PlannedChange],
    action: Ec2Action,
    apply: bool,
) -> BatchMutationReport {
    let start = Instant::now();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut results = Vec::new();
    let mut warnings = Vec::new();

    if !apply {
        for p in plans {
            let key = match p.disposition {
                ChangeDisposition::WillChange => "will_change",
                ChangeDisposition::Unchanged => "unchanged",
                ChangeDisposition::NotApplicable { .. } => "not_applicable",
            };
            *counts.entry(key.into()).or_insert(0) += 1;
            results.push(serde_json::to_value(p).unwrap_or(Value::Null));
        }
        return BatchMutationReport {
            service: "aws.ec2".into(),
            dry_run: true,
            counts,
            results,
            warnings,
            timing: Some(TimingStats {
                total_wall_seconds: start.elapsed().as_secs_f64(),
                completed_count: plans.len(),
                ..TimingStats::default()
            }),
        };
    }

    let to_apply: Vec<(usize, &PlannedChange)> = plans
        .iter()
        .enumerate()
        .filter(|(_, plan)| plan.disposition == ChangeDisposition::WillChange)
        .collect();

    let outcomes: BTreeMap<usize, (Result<(), CloudError>, f64)> = stream::iter(to_apply)
        .map(|(idx, plan)| async move {
            let item_start = Instant::now();
            let params = vec![
                ("Action".to_string(), action.api_action().to_string()),
                ("Version".to_string(), "2016-11-15".to_string()),
                ("InstanceId.1".to_string(), plan.resource_id.name.clone()),
            ];
            let res = client
                .query_xml(
                    "ec2",
                    &plan.resource_id.location,
                    &params,
                    Some(&plan.resource_id.project),
                )
                .await
                .map(|_| ());
            (idx, (res, item_start.elapsed().as_secs_f64()))
        })
        .buffer_unordered(APPLY_CONCURRENCY)
        .collect()
        .await;

    let mut applied_count = 0usize;
    let mut durations = Vec::new();
    for (idx, plan) in plans.iter().enumerate() {
        if plan.disposition != ChangeDisposition::WillChange {
            *counts.entry("skipped".into()).or_insert(0) += 1;
            results.push(serde_json::to_value(plan).unwrap_or(Value::Null));
            continue;
        }
        match outcomes.get(&idx) {
            Some((Ok(()), secs)) => {
                applied_count += 1;
                durations.push(*secs);
                *counts.entry("applied".into()).or_insert(0) += 1;
                results.push(json!({
                    "resource_id": plan.resource_id,
                    "action": plan.action,
                    "status": "applied",
                }));
            }
            Some((Err(e), _)) => {
                *counts.entry("failed".into()).or_insert(0) += 1;
                warnings.push(format!("{}: {e}", plan.resource_id.display_key()));
                results.push(json!({
                    "resource_id": plan.resource_id,
                    "action": plan.action,
                    "status": "failed",
                    "error": e.to_string(),
                }));
            }
            None => {}
        }
    }

    let min_seconds = durations.iter().copied().reduce(f64::min);
    let max_seconds = durations.iter().copied().reduce(f64::max);
    let avg_seconds = if durations.is_empty() {
        None
    } else {
        Some(durations.iter().sum::<f64>() / durations.len() as f64)
    };

    BatchMutationReport {
        service: "aws.ec2".into(),
        dry_run: false,
        counts,
        results,
        warnings,
        timing: Some(TimingStats {
            total_wall_seconds: start.elapsed().as_secs_f64(),
            completed_count: applied_count,
            min_seconds,
            avg_seconds,
            max_seconds,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ec2_describe_instances_xml_and_plans_stop() {
        let xml = r#"<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
  <reservationSet>
    <item>
      <instancesSet>
        <item>
          <instanceId>i-0123456789abcdef0</instanceId>
          <instanceType>t3.medium</instanceType>
          <instanceState><name>running</name></instanceState>
          <placement><availabilityZone>us-east-1a</availabilityZone></placement>
          <privateIpAddress>10.0.1.5</privateIpAddress>
          <tagSet>
            <item><key>Name</key><value>web-01</value></item>
            <item><key>env</key><value>prod</value></item>
          </tagSet>
        </item>
      </instancesSet>
    </item>
  </reservationSet>
</DescribeInstancesResponse>"#;

        let (rows, next) = parse_describe_instances_xml(xml, "111111111111", "us-east-1").unwrap();
        assert!(next.is_none());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].cell("name"), "web-01");
        assert_eq!(rows[0].cell("state"), "running");

        let start_plan = plan_instance_action(&rows, Ec2Action::Start);
        assert_eq!(start_plan[0].disposition, ChangeDisposition::Unchanged);

        let stop_plan = plan_instance_action(&rows, Ec2Action::Stop);
        assert_eq!(stop_plan[0].disposition, ChangeDisposition::WillChange);
        assert_eq!(stop_plan[0].fields[0].after, "stopped");

        let reboot_plan = plan_instance_action(&rows, Ec2Action::Reboot);
        assert_eq!(reboot_plan[0].disposition, ChangeDisposition::WillChange);
        assert_eq!(rows[0].cell("type"), "t3.medium");
        assert_eq!(rows[0].cell("az"), "us-east-1a");
        assert!(!rows[0].cell("id").is_empty());
        assert_eq!(rows[0].cell("unknown"), "-");
        let _ = rows[0].resource_id();
        let _ = rows[0].raw();
    }

    #[tokio::test]
    async fn apply_ec2_actions_dispatches_query_xml() {
        use crate::auth::{AwsAuthConfig, AwsCredentialProvider, AwsCredentials};
        use kctl_cloud::retry::RetrySchedule;
        use std::sync::Arc;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<StopInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"/>"#,
            ))
            .mount(&server)
            .await;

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
        let client = AwsClient::from_parts(http, auth)
            .with_retry_schedule(RetrySchedule::fast_for_tests(1))
            .with_endpoint_override("ec2", server.uri());

        let xml = r#"<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
          <reservationSet><item><instancesSet><item>
            <instanceId>i-0123</instanceId><instanceType>t3.medium</instanceType>
            <instanceState><name>running</name></instanceState>
          </item></instancesSet></item></reservationSet>
        </DescribeInstancesResponse>"#;
        let (rows, _) = parse_describe_instances_xml(xml, "111111111111", "us-east-1").unwrap();
        let plans = plan_instance_action(&rows, Ec2Action::Stop);
        let dry = apply_instance_actions(&client, &plans, Ec2Action::Stop, false).await;
        assert_eq!(dry.results.len(), 1);
        for action in [Ec2Action::Start, Ec2Action::Stop, Ec2Action::Reboot] {
            let applied = apply_instance_actions(&client, &plans, action, true).await;
            assert_eq!(applied.results.len(), 1);
        }
    }

    #[tokio::test]
    async fn apply_ec2_actions_fans_out_concurrently_preserving_order_and_skipped() {
        use crate::auth::{AwsAuthConfig, AwsCredentialProvider, AwsCredentials};
        use kctl_cloud::retry::RetrySchedule;
        use std::sync::{Arc, Mutex};
        use std::time::{Duration, Instant};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

        struct Ec2MutationResponder {
            arrivals: Arc<Mutex<Vec<Instant>>>,
        }

        impl Respond for Ec2MutationResponder {
            fn respond(&self, request: &Request) -> ResponseTemplate {
                self.arrivals.lock().unwrap().push(Instant::now());
                let body = String::from_utf8_lossy(&request.body);
                if body.contains("i-slow") {
                    ResponseTemplate::new(200)
                        .set_delay(Duration::from_millis(90))
                        .set_body_string(r#"<StopInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"/>"#)
                } else if body.contains("i-denied") {
                    ResponseTemplate::new(403).set_body_string(
                        r#"<Response><Errors><Error><Code>UnauthorizedOperation</Code><Message>denied</Message></Error></Errors></Response>"#,
                    )
                } else {
                    ResponseTemplate::new(200)
                        .set_delay(Duration::from_millis(5))
                        .set_body_string(r#"<StopInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"/>"#)
                }
            }
        }

        let server = MockServer::start().await;
        let arrivals = Arc::new(Mutex::new(Vec::new()));
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(Ec2MutationResponder {
                arrivals: Arc::clone(&arrivals),
            })
            .mount(&server)
            .await;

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
        let client = AwsClient::from_parts(http, auth)
            .with_retry_schedule(RetrySchedule::fast_for_tests(1))
            .with_endpoint_override("ec2", server.uri());

        let xml = r#"<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
          <reservationSet><item><instancesSet>
            <item><instanceId>i-slow</instanceId><instanceType>t3.micro</instanceType><instanceState><name>running</name></instanceState></item>
            <item><instanceId>i-already-stopped</instanceId><instanceType>t3.micro</instanceType><instanceState><name>stopped</name></instanceState></item>
            <item><instanceId>i-denied</instanceId><instanceType>t3.micro</instanceType><instanceState><name>running</name></instanceState></item>
            <item><instanceId>i-fast</instanceId><instanceType>t3.micro</instanceType><instanceState><name>running</name></instanceState></item>
          </instancesSet></item></reservationSet>
        </DescribeInstancesResponse>"#;
        let (rows, _) = parse_describe_instances_xml(xml, "111111111111", "us-east-1").unwrap();
        let plans = plan_instance_action(&rows, Ec2Action::Stop);
        let report = apply_instance_actions(&client, &plans, Ec2Action::Stop, true).await;

        assert_eq!(report.results.len(), 4);
        assert_eq!(report.results[0]["resource_id"]["name"], "i-slow");
        assert_eq!(report.results[0]["status"], "applied");
        assert_eq!(
            report.results[1]["resource_id"]["name"],
            "i-already-stopped"
        );
        assert_eq!(report.results[2]["resource_id"]["name"], "i-denied");
        assert_eq!(report.results[2]["status"], "failed");
        assert_eq!(report.results[3]["resource_id"]["name"], "i-fast");
        assert_eq!(report.results[3]["status"], "applied");

        assert_eq!(report.counts.get("applied").copied(), Some(2));
        assert_eq!(report.counts.get("skipped").copied(), Some(1));
        assert_eq!(report.counts.get("failed").copied(), Some(1));
        assert_eq!(report.warnings.len(), 1);
        assert!(report.warnings[0].contains("i-denied"));
        let timing = report.timing.unwrap();
        assert_eq!(timing.completed_count, 2);
        assert!(timing.min_seconds.is_some());
        assert!(timing.avg_seconds.is_some());
        assert!(timing.max_seconds.is_some());

        let times = arrivals.lock().unwrap();
        assert_eq!(times.len(), 3);
        assert!(
            times[2].duration_since(times[0]) < Duration::from_millis(85),
            "expected concurrent EC2 mutation dispatch, spread was {:?}",
            times[2].duration_since(times[0])
        );
    }
}
