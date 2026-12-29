//! AWS RDS service adapter: `DescribeDBInstances` (`awsQuery` XML),
//! [TabularRow], and dry-run/apply `ModifyDBInstance` maintenance-window updates.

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

pub const RDS_COLUMNS: &[ColumnSpec] = &[
    ColumnSpec::col("account", "ACCOUNT", ColumnWidth::Fixed(14), false),
    ColumnSpec::col("region", "REGION", ColumnWidth::Fixed(16), false),
    ColumnSpec::col("id", "DB IDENTIFIER", ColumnWidth::Min(18), false),
    ColumnSpec::col("engine", "ENGINE", ColumnWidth::Fixed(18), false),
    ColumnSpec::col("class", "CLASS", ColumnWidth::Fixed(16), false),
    ColumnSpec::col("status", "STATUS", ColumnWidth::Fixed(12), false),
    ColumnSpec::col("maint", "MAINT WINDOW", ColumnWidth::Fixed(20), false),
    ColumnSpec::extra("multi_az", "MULTI-AZ", ColumnWidth::Fixed(9)),
];

pub const RDS_VIEW: ViewSpec = ViewSpec {
    provider: CloudProvider::Aws,
    key: "rds",
    label: "RDS Databases",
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

/// Normalized AWS RDS DB instance row.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RdsInstance {
    pub account: String,
    pub region: String,
    pub db_instance_id: String,
    pub engine: String,
    pub engine_version: String,
    pub db_instance_class: String,
    pub status: String,
    pub maintenance_window: String,
    pub multi_az: bool,
    pub raw: Value,
}

impl TabularRow for RdsInstance {
    fn resource_id(&self) -> ResourceId {
        ResourceId::for_provider(
            CloudProvider::Aws,
            "rds",
            &self.account,
            &self.region,
            &self.db_instance_id,
            format!(
                "arn:aws:rds:{}:{}:db:{}",
                self.region, self.account, self.db_instance_id
            ),
        )
    }

    fn cell(&self, col_key: &str) -> Cow<'_, str> {
        match col_key {
            "account" => Cow::Borrowed(&self.account),
            "region" => Cow::Borrowed(&self.region),
            "id" => Cow::Borrowed(&self.db_instance_id),
            "engine" => Cow::Owned(format!("{} {}", self.engine, self.engine_version)),
            "class" => Cow::Borrowed(&self.db_instance_class),
            "status" => Cow::Borrowed(&self.status),
            "maint" => Cow::Borrowed(if self.maintenance_window.is_empty() {
                "-"
            } else {
                &self.maintenance_window
            }),
            "multi_az" => Cow::Borrowed(if self.multi_az { "yes" } else { "no" }),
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

/// List RDS DB instances in a concrete `(account, region)` target.
pub async fn list_db_instances(
    client: &AwsClient,
    target: &ScanTarget,
) -> Result<Vec<RdsInstance>, CloudError> {
    let region = target.region.as_deref().unwrap_or("us-east-1");
    let mut out = Vec::new();
    let mut marker: Option<String> = None;

    loop {
        let mut params = vec![
            ("Action".to_string(), "DescribeDBInstances".to_string()),
            ("Version".to_string(), "2014-10-31".to_string()),
        ];
        if let Some(m) = &marker {
            params.push(("Marker".to_string(), m.clone()));
        }
        let xml = client
            .query_xml("rds", region, &params, Some(&target.account))
            .await?;
        let (mut page, next) = parse_describe_db_instances_xml(&xml, &target.account, region)?;
        out.append(&mut page);
        marker = next;
        if marker.is_none() {
            break;
        }
    }
    Ok(out)
}

/// Parse RDS `DescribeDBInstancesResponse` XML.
pub fn parse_describe_db_instances_xml(
    xml: &str,
    account: &str,
    region: &str,
) -> Result<(Vec<RdsInstance>, Option<String>), CloudError> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| CloudError::transport(CloudProvider::Aws, format!("invalid RDS XML: {e}")))?;
    let marker = doc
        .descendants()
        .find(|n| n.has_tag_name("Marker"))
        .and_then(|n| n.text())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut out = Vec::new();
    for db in doc.descendants().filter(|n| n.has_tag_name("DBInstance")) {
        let child = |tag: &str| -> String {
            db.children()
                .find(|n| n.has_tag_name(tag))
                .and_then(|n| n.text())
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        };
        let id = child("DBInstanceIdentifier");
        if id.is_empty() {
            continue;
        }
        let engine = child("Engine");
        let engine_version = child("EngineVersion");
        let class = child("DBInstanceClass");
        let status = child("DBInstanceStatus");
        let maint = child("PreferredMaintenanceWindow");
        let multi_az = child("MultiAZ").eq_ignore_ascii_case("true");
        let raw = json!({
            "account": account,
            "region": region,
            "dbInstanceIdentifier": id,
            "engine": engine,
            "engineVersion": engine_version,
            "dbInstanceClass": class,
            "status": status,
            "preferredMaintenanceWindow": maint,
            "multiAZ": multi_az,
        });
        out.push(RdsInstance {
            account: account.to_string(),
            region: region.to_string(),
            db_instance_id: id,
            engine,
            engine_version,
            db_instance_class: class,
            status,
            maintenance_window: maint,
            multi_az,
            raw,
        });
    }
    Ok((out, marker))
}

/// Compute dry-run [PlannedChange]s to update RDS preferred maintenance windows.
pub fn plan_maintenance_window(instances: &[RdsInstance], new_window: &str) -> Vec<PlannedChange> {
    let target = new_window.trim();
    instances
        .iter()
        .map(|db| {
            let unchanged = db.maintenance_window.eq_ignore_ascii_case(target);
            PlannedChange {
                resource_id: db.resource_id(),
                action: "rds.modify_maintenance_window".into(),
                disposition: if unchanged {
                    ChangeDisposition::Unchanged
                } else {
                    ChangeDisposition::WillChange
                },
                fields: if unchanged {
                    vec![]
                } else {
                    vec![FieldDiff {
                        field: "preferredMaintenanceWindow".into(),
                        before: db.maintenance_window.clone(),
                        after: target.to_string(),
                    }]
                },
            }
        })
        .collect()
}

/// Bounded concurrent fan-out for RDS mutation writes.
const APPLY_CONCURRENCY: usize = 4;

/// Execute (or dry-run) planned RDS maintenance-window updates.
pub async fn apply_maintenance_windows(
    client: &AwsClient,
    plans: &[PlannedChange],
    new_window: &str,
    apply_immediately: bool,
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
            service: "aws.rds".into(),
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

    let trimmed_window = new_window.trim().to_string();
    let to_apply: Vec<(usize, &PlannedChange)> = plans
        .iter()
        .enumerate()
        .filter(|(_, plan)| plan.disposition == ChangeDisposition::WillChange)
        .collect();

    let outcomes: BTreeMap<usize, (Result<(), CloudError>, f64)> = stream::iter(to_apply)
        .map(|(idx, plan)| {
            let win = trimmed_window.clone();
            async move {
                let item_start = Instant::now();
                let params = vec![
                    ("Action".to_string(), "ModifyDBInstance".to_string()),
                    ("Version".to_string(), "2014-10-31".to_string()),
                    (
                        "DBInstanceIdentifier".to_string(),
                        plan.resource_id.name.clone(),
                    ),
                    ("PreferredMaintenanceWindow".to_string(), win),
                    (
                        "ApplyImmediately".to_string(),
                        if apply_immediately { "true" } else { "false" }.to_string(),
                    ),
                ];
                let res = client
                    .query_xml(
                        "rds",
                        &plan.resource_id.location,
                        &params,
                        Some(&plan.resource_id.project),
                    )
                    .await
                    .map(|_| ());
                (idx, (res, item_start.elapsed().as_secs_f64()))
            }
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
        service: "aws.rds".into(),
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
    fn parses_rds_xml_and_plans_maintenance_window() {
        let xml = r#"<DescribeDBInstancesResponse xmlns="http://rds.amazonaws.com/doc/2014-10-31/">
  <DescribeDBInstancesResult>
    <DBInstances>
      <DBInstance>
        <DBInstanceIdentifier>orders-prod</DBInstanceIdentifier>
        <Engine>postgres</Engine>
        <EngineVersion>16.4</EngineVersion>
        <DBInstanceClass>db.r6g.large</DBInstanceClass>
        <DBInstanceStatus>available</DBInstanceStatus>
        <PreferredMaintenanceWindow>sun:03:00-sun:04:00</PreferredMaintenanceWindow>
        <MultiAZ>true</MultiAZ>
      </DBInstance>
    </DBInstances>
  </DescribeDBInstancesResult>
</DescribeDBInstancesResponse>"#;

        let (rows, marker) =
            parse_describe_db_instances_xml(xml, "111111111111", "ap-southeast-1").unwrap();
        assert!(marker.is_none());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].cell("engine"), "postgres 16.4");
        assert_eq!(rows[0].cell("multi_az"), "yes");

        let noop = plan_maintenance_window(&rows, "sun:03:00-sun:04:00");
        assert_eq!(noop[0].disposition, ChangeDisposition::Unchanged);

        let upd = plan_maintenance_window(&rows, "sat:02:00-sat:03:00");
        assert_eq!(upd[0].disposition, ChangeDisposition::WillChange);
        assert_eq!(rows[0].cell("class"), "db.r6g.large");
        assert_eq!(rows[0].cell("status"), "available");
        assert!(!rows[0].cell("window").is_empty());
        assert_eq!(rows[0].cell("unknown"), "-");
        let _ = rows[0].resource_id();
        let _ = rows[0].raw();
    }

    #[tokio::test]
    async fn apply_rds_maintenance_window_dispatches_query_xml() {
        use crate::auth::{AwsAuthConfig, AwsCredentialProvider, AwsCredentials};
        use kctl_cloud::retry::RetrySchedule;
        use std::sync::Arc;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<ModifyDBInstanceResponse xmlns="http://rds.amazonaws.com/doc/2014-10-31/"/>"#,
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
            .with_endpoint_override("rds", server.uri());

        let xml = r#"<DescribeDBInstancesResponse xmlns="http://rds.amazonaws.com/doc/2014-10-31/">
          <DescribeDBInstancesResult><DBInstances><DBInstance>
            <DBInstanceIdentifier>prod-pg-01</DBInstanceIdentifier>
            <Engine>postgres</Engine><EngineVersion>16.4</EngineVersion>
            <DBInstanceClass>db.r6g.large</DBInstanceClass>
            <DBInstanceStatus>available</DBInstanceStatus>
            <PreferredMaintenanceWindow>sun:03:00-sun:04:00</PreferredMaintenanceWindow>
          </DBInstance></DBInstances></DescribeDBInstancesResult>
        </DescribeDBInstancesResponse>"#;
        let (rows, _) =
            parse_describe_db_instances_xml(xml, "111111111111", "ap-southeast-1").unwrap();
        let plans = plan_maintenance_window(&rows, "sat:02:00-sat:03:00");
        let dry =
            apply_maintenance_windows(&client, &plans, "sat:02:00-sat:03:00", false, false).await;
        assert_eq!(dry.results.len(), 1);
        let applied =
            apply_maintenance_windows(&client, &plans, "sat:02:00-sat:03:00", false, true).await;
        assert_eq!(applied.results.len(), 1);
    }

    #[tokio::test]
    async fn apply_rds_maintenance_fans_out_concurrently_preserving_order_and_skipped() {
        use crate::auth::{AwsAuthConfig, AwsCredentialProvider, AwsCredentials};
        use kctl_cloud::retry::RetrySchedule;
        use std::sync::{Arc, Mutex};
        use std::time::{Duration, Instant};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

        struct RdsMutationResponder {
            arrivals: Arc<Mutex<Vec<Instant>>>,
        }

        impl Respond for RdsMutationResponder {
            fn respond(&self, request: &Request) -> ResponseTemplate {
                self.arrivals.lock().unwrap().push(Instant::now());
                let body = String::from_utf8_lossy(&request.body);
                if body.contains("db-slow") {
                    ResponseTemplate::new(200)
                        .set_delay(Duration::from_millis(90))
                        .set_body_string(r#"<ModifyDBInstanceResponse xmlns="http://rds.amazonaws.com/doc/2014-10-31/"/>"#)
                } else if body.contains("db-denied") {
                    ResponseTemplate::new(403).set_body_string(
                        r#"<ErrorResponse><Error><Code>AccessDenied</Code><Message>denied</Message></Error></ErrorResponse>"#,
                    )
                } else {
                    ResponseTemplate::new(200)
                        .set_delay(Duration::from_millis(5))
                        .set_body_string(r#"<ModifyDBInstanceResponse xmlns="http://rds.amazonaws.com/doc/2014-10-31/"/>"#)
                }
            }
        }

        let server = MockServer::start().await;
        let arrivals = Arc::new(Mutex::new(Vec::new()));
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(RdsMutationResponder {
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
            .with_endpoint_override("rds", server.uri());

        let xml = r#"<DescribeDBInstancesResponse xmlns="http://rds.amazonaws.com/doc/2014-10-31/">
          <DescribeDBInstancesResult><DBInstances>
            <DBInstance><DBInstanceIdentifier>db-slow</DBInstanceIdentifier><Engine>postgres</Engine><EngineVersion>16.4</EngineVersion><DBInstanceClass>db.t4g.micro</DBInstanceClass><DBInstanceStatus>available</DBInstanceStatus><PreferredMaintenanceWindow>sun:03:00-sun:04:00</PreferredMaintenanceWindow></DBInstance>
            <DBInstance><DBInstanceIdentifier>db-unchanged</DBInstanceIdentifier><Engine>postgres</Engine><EngineVersion>16.4</EngineVersion><DBInstanceClass>db.t4g.micro</DBInstanceClass><DBInstanceStatus>available</DBInstanceStatus><PreferredMaintenanceWindow>sat:02:00-sat:03:00</PreferredMaintenanceWindow></DBInstance>
            <DBInstance><DBInstanceIdentifier>db-denied</DBInstanceIdentifier><Engine>postgres</Engine><EngineVersion>16.4</EngineVersion><DBInstanceClass>db.t4g.micro</DBInstanceClass><DBInstanceStatus>available</DBInstanceStatus><PreferredMaintenanceWindow>sun:03:00-sun:04:00</PreferredMaintenanceWindow></DBInstance>
            <DBInstance><DBInstanceIdentifier>db-fast</DBInstanceIdentifier><Engine>postgres</Engine><EngineVersion>16.4</EngineVersion><DBInstanceClass>db.t4g.micro</DBInstanceClass><DBInstanceStatus>available</DBInstanceStatus><PreferredMaintenanceWindow>sun:03:00-sun:04:00</PreferredMaintenanceWindow></DBInstance>
          </DBInstances></DescribeDBInstancesResult>
        </DescribeDBInstancesResponse>"#;
        let (rows, _) =
            parse_describe_db_instances_xml(xml, "111111111111", "ap-southeast-1").unwrap();
        let plans = plan_maintenance_window(&rows, "sat:02:00-sat:03:00");
        let report =
            apply_maintenance_windows(&client, &plans, "sat:02:00-sat:03:00", true, true).await;

        assert_eq!(report.results.len(), 4);
        assert_eq!(report.results[0]["resource_id"]["name"], "db-slow");
        assert_eq!(report.results[0]["status"], "applied");
        assert_eq!(report.results[1]["resource_id"]["name"], "db-unchanged");
        assert_eq!(report.results[2]["resource_id"]["name"], "db-denied");
        assert_eq!(report.results[2]["status"], "failed");
        assert_eq!(report.results[3]["resource_id"]["name"], "db-fast");
        assert_eq!(report.results[3]["status"], "applied");

        assert_eq!(report.counts.get("applied").copied(), Some(2));
        assert_eq!(report.counts.get("skipped").copied(), Some(1));
        assert_eq!(report.counts.get("failed").copied(), Some(1));
        assert_eq!(report.warnings.len(), 1);
        assert!(report.warnings[0].contains("db-denied"));
        let timing = report.timing.unwrap();
        assert_eq!(timing.completed_count, 2);
        assert!(timing.min_seconds.is_some());
        assert!(timing.avg_seconds.is_some());
        assert!(timing.max_seconds.is_some());

        let times = arrivals.lock().unwrap();
        assert_eq!(times.len(), 3);
        assert!(
            times[2].duration_since(times[0]) < Duration::from_millis(85),
            "expected concurrent RDS mutation dispatch, spread was {:?}",
            times[2].duration_since(times[0])
        );
    }
}
