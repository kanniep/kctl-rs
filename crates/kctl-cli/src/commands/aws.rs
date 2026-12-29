//! Scriptable AWS CLI subcommands: `kctl aws resources|ec2|rds`.
//!
//! Safe by default (dry-run unless `--apply` / `--yes`, respects `--readonly`),
//! multi-scope (`--org`, `--ou`, `-a/--account`, `--accounts-file`, `--region`),
//! and machine-readable `--json` on stdout.

use std::path::PathBuf;
use std::sync::Arc;

use clap::{Args, Subcommand, ValueEnum};
use comfy_table::Table;
use futures::stream::{self, StreamExt};
use kctl_aws::services::{ec2, rds};
use kctl_aws::{AwsAuthConfig, AwsBackend, AwsClient};
use kctl_cloud::{CloudProvider, CloudScopeQuery, ProviderBackend, ScopeRoot};
use kctl_core::config::{active_profile, load_config};

/// Bounded concurrent fan-out for AWS CLI multi-target discovery reads.
const AWS_CLI_CONCURRENCY: usize = 16;

/// Shared AWS multi-account / multi-region scope flags.
#[derive(Debug, Clone, Args, Default)]
pub struct AwsScopeArgs {
    /// AWS Organization ID (`o-*`) or Root ID (`r-*`).
    #[arg(long, value_name = "ORG_ID")]
    pub org: Option<String>,
    /// AWS Organizational Unit ID (`ou-*`), repeatable.
    #[arg(long, value_name = "OU_ID")]
    pub ou: Vec<String>,
    /// AWS Account ID (12-digit), repeatable.
    #[arg(short = 'a', long = "account", value_name = "ACCOUNT_ID")]
    pub account: Vec<String>,
    /// File containing one AWS Account ID per line (`#` comments ignored).
    #[arg(long, value_name = "PATH")]
    pub accounts_file: Option<PathBuf>,
    /// AWS region(s) to scan (repeatable; defaults to profile `[aws].default_regions`).
    #[arg(short = 'r', long = "region", value_name = "REGION")]
    pub region: Vec<String>,
    /// AWS CLI profile name (overrides `AWS_PROFILE` and profile `[aws].profile`).
    #[arg(long, value_name = "PROFILE")]
    pub profile: Option<String>,
    /// Cross-account IAM role name to assume in member accounts.
    #[arg(long, value_name = "ROLE")]
    pub assume_role: Option<String>,
    /// Emit machine-readable JSON on stdout.
    #[arg(long)]
    pub json: bool,
}

impl AwsScopeArgs {
    pub async fn to_query(&self) -> anyhow::Result<CloudScopeQuery> {
        let mut roots = Vec::new();
        if let Some(org) = &self.org {
            roots.push(ScopeRoot::Root(org.clone()));
        }
        for ou in &self.ou {
            roots.push(ScopeRoot::Group(ou.clone()));
        }
        for acct in &self.account {
            roots.push(ScopeRoot::Unit(acct.clone()));
        }
        if let Some(path) = &self.accounts_file {
            let text = tokio::fs::read_to_string(path).await?;
            for line in text.lines() {
                let t = line.trim();
                if !t.is_empty() && !t.starts_with('#') {
                    roots.push(ScopeRoot::Unit(t.to_string()));
                }
            }
        }
        let accessible = roots.is_empty();
        Ok(CloudScopeQuery {
            provider: Some(CloudProvider::Aws),
            roots,
            regions: self.region.clone(),
            env_mode: None,
            recursive: true,
            accessible,
        })
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Ec2ActionArg {
    Start,
    Stop,
    Reboot,
}

impl From<Ec2ActionArg> for ec2::Ec2Action {
    fn from(v: Ec2ActionArg) -> Self {
        match v {
            Ec2ActionArg::Start => Self::Start,
            Ec2ActionArg::Stop => Self::Stop,
            Ec2ActionArg::Reboot => Self::Reboot,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum AwsCommand {
    /// Fleet-wide AWS resource search via Resource Explorer 2.
    Resources {
        #[command(flatten)]
        scope: AwsScopeArgs,
    },
    /// List EC2 instances or plan/apply lifecycle actions (start|stop|reboot).
    Ec2 {
        #[command(flatten)]
        scope: AwsScopeArgs,
        /// Optional lifecycle mutation (dry-run by default unless --apply/--yes).
        #[arg(long, value_enum)]
        action: Option<Ec2ActionArg>,
        /// Filter instance IDs when applying a mutation (repeatable).
        #[arg(long = "instance-id", value_name = "ID")]
        instance_ids: Vec<String>,
        /// Execute mutations (defaults to dry-run).
        #[arg(long, alias = "yes")]
        apply: bool,
    },
    /// List RDS DB instances or plan/apply maintenance-window updates.
    Rds {
        #[command(flatten)]
        scope: AwsScopeArgs,
        /// Desired preferred maintenance window (e.g. `sun:03:00-sun:04:00`).
        #[arg(long, value_name = "WINDOW")]
        maintenance_window: Option<String>,
        /// Apply maintenance-window modification immediately.
        #[arg(long)]
        apply_immediately: bool,
        /// Execute mutations (defaults to dry-run).
        #[arg(long, alias = "yes")]
        apply: bool,
    },
}

async fn build_backend(scope: &AwsScopeArgs) -> anyhow::Result<(Arc<AwsClient>, AwsBackend)> {
    let cfg = load_config().await?;
    let prof = active_profile(&cfg).await?;
    let aws_prof = prof.as_ref().map(|p| p.aws.clone()).unwrap_or_default();

    let auth_cfg = AwsAuthConfig {
        profile: scope.profile.clone().or(aws_prof.profile),
        assume_role_name: scope.assume_role.clone().or(aws_prof.assume_role_name),
        external_id: aws_prof.external_id,
        ..AwsAuthConfig::default()
    };
    let client = Arc::new(AwsClient::new(auth_cfg).await?);
    let regions = if !scope.region.is_empty() {
        scope.region.clone()
    } else {
        aws_prof.default_regions
    };
    let agg = aws_prof.aggregator_region.unwrap_or_else(|| {
        regions
            .first()
            .cloned()
            .unwrap_or_else(|| "us-east-1".into())
    });
    let backend = AwsBackend::new(Arc::clone(&client), agg, regions);
    Ok((client, backend))
}

pub async fn run(cmd: AwsCommand, readonly: bool) -> anyhow::Result<()> {
    match cmd {
        AwsCommand::Resources { scope } => {
            let (_, backend) = build_backend(&scope).await?;
            let query = scope.to_query().await?;
            let tree = backend.resolve_scope(&query).await?;
            let batch = backend.discover_view("re2", &tree).await?;
            render_view(&kctl_aws::RE2_VIEW, &batch, scope.json)?;
        }
        AwsCommand::Ec2 {
            scope,
            action,
            instance_ids,
            apply,
        } => {
            let (client, backend) = build_backend(&scope).await?;
            let query = scope.to_query().await?;
            let tree = backend.resolve_scope(&query).await?;
            if let Some(act) = action {
                if apply && readonly {
                    anyhow::bail!("refusing --apply in --readonly mode");
                }
                let regions = if !scope.region.is_empty() {
                    scope.region.clone()
                } else {
                    vec!["us-east-1".to_string()]
                };
                let targets = tree.scan_targets(&regions);
                let (mut instances, warnings) = collect_ec2_instances(&client, &targets).await;
                for w in &warnings {
                    eprintln!("warning: {w}");
                }
                if !instance_ids.is_empty() {
                    instances.retain(|i| instance_ids.iter().any(|id| id == &i.instance_id));
                }
                let act: ec2::Ec2Action = act.into();
                let plans = ec2::plan_instance_action(&instances, act);
                let report = ec2::apply_instance_actions(&client, &plans, act, apply).await;
                if scope.json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "AWS EC2 {} ({}): {:?}",
                        act.as_str(),
                        if report.dry_run { "DRY-RUN" } else { "APPLIED" },
                        report.counts
                    );
                }
            } else {
                let batch = backend.discover_view("ec2", &tree).await?;
                render_view(&ec2::EC2_VIEW, &batch, scope.json)?;
            }
        }
        AwsCommand::Rds {
            scope,
            maintenance_window,
            apply_immediately,
            apply,
        } => {
            let (client, backend) = build_backend(&scope).await?;
            let query = scope.to_query().await?;
            let tree = backend.resolve_scope(&query).await?;
            if let Some(win) = maintenance_window {
                if apply && readonly {
                    anyhow::bail!("refusing --apply in --readonly mode");
                }
                let regions = if !scope.region.is_empty() {
                    scope.region.clone()
                } else {
                    vec!["us-east-1".to_string()]
                };
                let targets = tree.scan_targets(&regions);
                let (dbs, warnings) = collect_rds_instances(&client, &targets).await;
                for w in &warnings {
                    eprintln!("warning: {w}");
                }
                let plans = rds::plan_maintenance_window(&dbs, &win);
                let report =
                    rds::apply_maintenance_windows(&client, &plans, &win, apply_immediately, apply)
                        .await;
                if scope.json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "AWS RDS maintenance-window ({}): {:?}",
                        if report.dry_run { "DRY-RUN" } else { "APPLIED" },
                        report.counts
                    );
                }
            } else {
                let batch = backend.discover_view("rds", &tree).await?;
                render_view(&rds::RDS_VIEW, &batch, scope.json)?;
            }
        }
    }
    Ok(())
}

async fn collect_ec2_instances(
    client: &AwsClient,
    targets: &[kctl_cloud::ScanTarget],
) -> (Vec<ec2::Ec2Instance>, Vec<String>) {
    let mut per_target = stream::iter(targets.iter().enumerate())
        .map(|(idx, target)| async move {
            let res = ec2::list_instances(client, target).await;
            (idx, target, res)
        })
        .buffer_unordered(AWS_CLI_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;
    per_target.sort_by_key(|(idx, _, _)| *idx);
    let mut instances = Vec::new();
    let mut warnings = Vec::new();
    for (_, target, res) in per_target {
        match res {
            Ok(mut list) => instances.append(&mut list),
            Err(e) => warnings.push(format!(
                "{}/{}: {}",
                target.account,
                target.region.as_deref().unwrap_or("global"),
                e
            )),
        }
    }
    (instances, warnings)
}

async fn collect_rds_instances(
    client: &AwsClient,
    targets: &[kctl_cloud::ScanTarget],
) -> (Vec<rds::RdsInstance>, Vec<String>) {
    let mut per_target = stream::iter(targets.iter().enumerate())
        .map(|(idx, target)| async move {
            let res = rds::list_db_instances(client, target).await;
            (idx, target, res)
        })
        .buffer_unordered(AWS_CLI_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;
    per_target.sort_by_key(|(idx, _, _)| *idx);
    let mut dbs = Vec::new();
    let mut warnings = Vec::new();
    for (_, target, res) in per_target {
        match res {
            Ok(mut list) => dbs.append(&mut list),
            Err(e) => warnings.push(format!(
                "{}/{}: {}",
                target.account,
                target.region.as_deref().unwrap_or("global"),
                e
            )),
        }
    }
    (dbs, warnings)
}

fn render_view(
    spec: &kctl_cloud::ViewSpec,
    batch: &kctl_cloud::ViewDiscoveryBatch,
    json_out: bool,
) -> anyhow::Result<()> {
    if json_out {
        let items: Vec<&serde_json::Value> = batch.rows.iter().map(|r| r.raw()).collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "provider": spec.provider.id(),
                "view": spec.key,
                "count": items.len(),
                "items": items,
                "warnings": batch.warnings,
            }))?
        );
        return Ok(());
    }

    for w in &batch.warnings {
        eprintln!("warning: {w}");
    }
    let cols: Vec<_> = spec.columns.iter().filter(|c| c.default_on).collect();
    let mut table = Table::new();
    table.set_header(cols.iter().map(|c| c.title));
    for row in &batch.rows {
        table.add_row(cols.iter().map(|c| row.cell(c.key).into_owned()));
    }
    println!("{table}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kctl_cloud::ViewDiscoveryBatch;

    #[tokio::test]
    async fn aws_scope_args_build_scope_query() {
        let s = AwsScopeArgs {
            org: Some("o-123".into()),
            ou: vec!["ou-abc".into()],
            account: vec!["111122223333".into()],
            region: vec!["us-east-1".into()],
            ..AwsScopeArgs::default()
        };
        let q = s.to_query().await.unwrap();
        assert_eq!(q.provider, Some(CloudProvider::Aws));
        assert_eq!(q.roots.len(), 3);
        assert_eq!(q.regions, vec!["us-east-1"]);

        let empty = AwsScopeArgs::default();
        let q2 = empty.to_query().await.unwrap();
        assert!(q2.roots.is_empty());
    }

    #[test]
    fn render_view_handles_json_and_table() {
        let batch = ViewDiscoveryBatch {
            rows: Vec::new(),
            scanned_targets: Vec::new(),
            warnings: vec!["access denied on ou-1".into()],
        };
        render_view(&ec2::EC2_VIEW, &batch, true).unwrap();
        render_view(&ec2::EC2_VIEW, &batch, false).unwrap();
    }

    #[tokio::test]
    async fn collect_ec2_instances_fans_out_deterministically_with_partial_error() {
        use kctl_aws::{AwsCredentialProvider, AwsCredentials};
        use kctl_cloud::ScanTarget;
        use kctl_cloud::retry::RetrySchedule;
        use std::sync::Mutex;
        use std::time::{Duration, Instant};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

        struct Ec2ListResponder {
            arrivals: Arc<Mutex<Vec<Instant>>>,
        }

        impl Respond for Ec2ListResponder {
            fn respond(&self, request: &Request) -> ResponseTemplate {
                self.arrivals.lock().unwrap().push(Instant::now());
                let auth = request
                    .headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default();
                if auth.contains("/us-east-1/") {
                    ResponseTemplate::new(200)
                        .set_delay(Duration::from_millis(90))
                        .set_body_string(r#"<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><reservationSet><item><instancesSet><item><instanceId>i-east</instanceId><instanceType>t3.micro</instanceType><instanceState><name>running</name></instanceState></item></instancesSet></item></reservationSet></DescribeInstancesResponse>"#)
                } else if auth.contains("/eu-west-1/") {
                    ResponseTemplate::new(403).set_body_string(
                        r#"<Response><Errors><Error><Code>UnauthorizedOperation</Code><Message>denied</Message></Error></Errors></Response>"#,
                    )
                } else {
                    ResponseTemplate::new(200)
                        .set_delay(Duration::from_millis(5))
                        .set_body_string(r#"<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><reservationSet><item><instancesSet><item><instanceId>i-ap</instanceId><instanceType>t3.micro</instanceType><instanceState><name>running</name></instanceState></item></instancesSet></item></reservationSet></DescribeInstancesResponse>"#)
                }
            }
        }

        let server = MockServer::start().await;
        let arrivals = Arc::new(Mutex::new(Vec::new()));
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(Ec2ListResponder {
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

        let targets = vec![
            ScanTarget {
                account: "111111111111".into(),
                region: Some("us-east-1".into()),
            },
            ScanTarget {
                account: "111111111111".into(),
                region: Some("eu-west-1".into()),
            },
            ScanTarget {
                account: "111111111111".into(),
                region: Some("ap-southeast-1".into()),
            },
        ];

        let (instances, warnings) = collect_ec2_instances(&client, &targets).await;
        let ids: Vec<&str> = instances.iter().map(|i| i.instance_id.as_str()).collect();
        assert_eq!(ids, vec!["i-east", "i-ap"]);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("eu-west-1"));

        let times = arrivals.lock().unwrap();
        assert_eq!(times.len(), 3);
        assert!(
            times[2].duration_since(times[0]) < Duration::from_millis(85),
            "expected concurrent AWS CLI fan-out, spread was {:?}",
            times[2].duration_since(times[0])
        );
    }
}
