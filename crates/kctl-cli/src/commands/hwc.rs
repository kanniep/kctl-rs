//! Scriptable Huawei Cloud CLI subcommands: kctl hwc resources|ecs|rds.
//!
//! Safe by default (dry-run unless --apply / --yes, respects --readonly),
//! multi-scope (--domain, --ep, -r/--region), and machine-readable --json on stdout.

use std::sync::Arc;

use clap::{Args, Subcommand, ValueEnum};
use comfy_table::Table;
use futures::stream::{self, StreamExt};
use kctl_cloud::{ChangeDisposition, CloudProvider, CloudScopeQuery, ProviderBackend, ScopeRoot};
use kctl_core::config::{active_profile, load_config};
use kctl_hwc::services::{ecs, rds};
use kctl_hwc::{HwcBackend, HwcClient};

/// Bounded concurrent fan-out for HWC CLI multi-region / multi-EP reads.
const HWC_READ_CONCURRENCY: usize = 16;
/// Bounded concurrent fan-out for HWC CLI mutations.
const HWC_APPLY_CONCURRENCY: usize = 4;

/// Shared Huawei Cloud scope flags.
#[derive(Debug, Clone, Args, Default)]
pub struct HwcScopeArgs {
    /// IAM Domain ID (for Config RMS fleet-wide discovery).
    #[arg(long, value_name = "DOMAIN_ID")]
    pub domain: Option<String>,
    /// Enterprise Project ID(s), repeatable ("0" = default).
    #[arg(long, value_name = "EP_ID")]
    pub ep: Vec<String>,
    /// Region(s) to scan (repeatable; defaults to profile `[hwc].default_regions`).
    #[arg(short = 'r', long = "region", value_name = "REGION")]
    pub region: Vec<String>,
    /// Emit machine-readable JSON on stdout.
    #[arg(long)]
    pub json: bool,
}

impl HwcScopeArgs {
    pub fn to_query(&self, default_ep: Option<&str>) -> CloudScopeQuery {
        let mut roots = Vec::new();
        if let Some(dom) = &self.domain {
            roots.push(ScopeRoot::Root(dom.clone()));
        }
        for ep in &self.ep {
            roots.push(ScopeRoot::Group(ep.clone()));
        }
        if roots.is_empty()
            && let Some(ep) = default_ep.filter(|s| !s.is_empty())
        {
            roots.push(ScopeRoot::Group(ep.to_string()));
        }
        let accessible = roots.is_empty();
        CloudScopeQuery {
            provider: Some(CloudProvider::Hwc),
            roots,
            regions: self.region.clone(),
            env_mode: None,
            recursive: true,
            accessible,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum EcsActionArg {
    Start,
    Stop,
    Reboot,
}

impl From<EcsActionArg> for ecs::EcsAction {
    fn from(v: EcsActionArg) -> Self {
        match v {
            EcsActionArg::Start => Self::Start,
            EcsActionArg::Stop => Self::Stop,
            EcsActionArg::Reboot => Self::Reboot,
        }
    }
}

/// Top-level kctl hwc subcommands.
#[derive(Debug, Subcommand)]
pub enum HwcCommand {
    /// Search Huawei Cloud resources via Config RMS.
    Resources {
        #[command(flatten)]
        scope: HwcScopeArgs,
    },
    /// Inspect or operate HWC ECS instances (dry-run by default).
    Ecs {
        #[command(flatten)]
        scope: HwcScopeArgs,
        /// Lifecycle action to plan/apply (start|stop|reboot).
        #[arg(long, value_enum)]
        action: Option<EcsActionArg>,
        /// Apply planned mutations (default is dry-run).
        #[arg(long, alias = "yes")]
        apply: bool,
    },
    /// Inspect or update maintenance windows on HWC RDS instances (dry-run by default).
    Rds {
        #[command(flatten)]
        scope: HwcScopeArgs,
        /// Maintenance window start time (HH:MM UTC, e.g. 02:00).
        #[arg(long)]
        start_time: Option<String>,
        /// Maintenance window end time (HH:MM UTC, e.g. 06:00).
        #[arg(long)]
        end_time: Option<String>,
        /// Apply planned mutations (default is dry-run).
        #[arg(long, alias = "yes")]
        apply: bool,
    },
}

/// Execute a kctl hwc subcommand.
pub async fn run(cmd: HwcCommand, readonly: bool) -> anyhow::Result<()> {
    let cfg = load_config().await.unwrap_or_default();
    let hwc_cfg = active_profile(&cfg)
        .await
        .ok()
        .flatten()
        .map(|p| p.hwc)
        .unwrap_or_default();

    let regions_for = |explicit: &[String]| -> Vec<String> {
        if !explicit.is_empty() {
            explicit.to_vec()
        } else if !hwc_cfg.default_regions.is_empty() {
            hwc_cfg.default_regions.clone()
        } else {
            vec!["ap-southeast-3".to_string()]
        }
    };

    match cmd {
        HwcCommand::Resources { scope } => {
            let client = Arc::new(HwcClient::from_env(None).await?);
            let regions = regions_for(&scope.region);
            let backend = HwcBackend::new(
                client,
                scope.domain.clone().or(hwc_cfg.domain_name.clone()),
                regions,
                Some(hwc_cfg.default_enterprise_project.clone()),
            );
            let tree = backend
                .resolve_scope(&scope.to_query(Some(hwc_cfg.default_enterprise_project.as_str())))
                .await?;
            let batch = backend.discover_view("rms", &tree).await?;
            if scope.json {
                let raw: Vec<&serde_json::Value> = batch.rows.iter().map(|r| r.raw()).collect();
                println!("{}", serde_json::to_string_pretty(&raw)?);
            } else {
                let mut table = Table::new();
                table.set_header(["EP", "REGION", "TYPE", "NAME"]);
                for row in &batch.rows {
                    table.add_row([
                        row.cell("account").to_string(),
                        row.cell("region").to_string(),
                        row.cell("type").to_string(),
                        row.cell("name").to_string(),
                    ]);
                }
                println!("{table}");
            }
            for w in &batch.warnings {
                eprintln!("warning: {w}");
            }
        }
        HwcCommand::Ecs {
            scope,
            action,
            apply,
        } => {
            if apply && readonly {
                anyhow::bail!("--apply is forbidden when --readonly is active");
            }
            let client = Arc::new(HwcClient::from_env(None).await?);
            let regions = regions_for(&scope.region);
            let backend = HwcBackend::new(
                Arc::clone(&client),
                scope.domain.clone().or(hwc_cfg.domain_name.clone()),
                regions.clone(),
                Some(hwc_cfg.default_enterprise_project.clone()),
            );
            let tree = backend
                .resolve_scope(&scope.to_query(Some(hwc_cfg.default_enterprise_project.as_str())))
                .await?;

            let (rows, warnings) = collect_ecs_servers(&client, &regions, &tree.accounts).await;
            for w in &warnings {
                eprintln!("warning: {w}");
            }

            if let Some(act) = action {
                let act: ecs::EcsAction = act.into();
                let changes = ecs::plan_ecs_action(&rows, act);
                if scope.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "dry_run": !apply,
                            "changes": changes,
                        }))?
                    );
                } else {
                    for c in &changes {
                        println!(
                            "{} [{}] {:?}",
                            c.resource_id.display_key(),
                            c.action,
                            c.disposition
                        );
                    }
                }
                if apply {
                    let to_apply: Vec<(usize, &ecs::EcsServerRow)> = rows
                        .iter()
                        .zip(&changes)
                        .enumerate()
                        .filter(|(_, (_, c))| c.disposition == ChangeDisposition::WillChange)
                        .map(|(idx, (row, _))| (idx, row))
                        .collect();
                    let mut outcomes: Vec<(usize, Result<String, kctl_cloud::CloudError>)> =
                        stream::iter(to_apply)
                            .map(|(idx, row)| {
                                let client = Arc::clone(&client);
                                async move {
                                    let res = ecs::apply_ecs_action(
                                        &client,
                                        &row.region,
                                        &row.project_id,
                                        &row.id,
                                        act,
                                    )
                                    .await;
                                    (idx, res)
                                }
                            })
                            .buffer_unordered(HWC_APPLY_CONCURRENCY)
                            .collect()
                            .await;
                    outcomes.sort_by_key(|(idx, _)| *idx);
                    for (_, res) in outcomes {
                        let _ = res?;
                    }
                }
            } else if scope.json {
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else {
                let mut table = Table::new();
                table.set_header(["EP", "REGION", "ID", "NAME", "FLAVOR", "STATUS"]);
                for r in &rows {
                    table.add_row([
                        r.enterprise_project_id.as_str(),
                        r.region.as_str(),
                        r.id.as_str(),
                        r.name.as_str(),
                        r.flavor.as_str(),
                        r.status.as_str(),
                    ]);
                }
                println!("{table}");
            }
        }
        HwcCommand::Rds {
            scope,
            start_time,
            end_time,
            apply,
        } => {
            if apply && readonly {
                anyhow::bail!("--apply is forbidden when --readonly is active");
            }
            let client = Arc::new(HwcClient::from_env(None).await?);
            let regions = regions_for(&scope.region);
            let backend = HwcBackend::new(
                Arc::clone(&client),
                scope.domain.clone().or(hwc_cfg.domain_name.clone()),
                regions.clone(),
                Some(hwc_cfg.default_enterprise_project.clone()),
            );
            let _tree = backend
                .resolve_scope(&scope.to_query(Some(hwc_cfg.default_enterprise_project.as_str())))
                .await?;

            let (rows, warnings) = collect_rds_instances(&client, &regions).await;
            for w in &warnings {
                eprintln!("warning: {w}");
            }

            if let (Some(st), Some(et)) = (start_time, end_time) {
                let changes = rds::plan_rds_maintenance(&rows, &st, &et);
                if scope.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "dry_run": !apply,
                            "changes": changes,
                        }))?
                    );
                } else {
                    for c in &changes {
                        println!(
                            "{} [{}] {:?}",
                            c.resource_id.display_key(),
                            c.action,
                            c.disposition
                        );
                    }
                }
                if apply {
                    let to_apply: Vec<(usize, &rds::HwcRdsRow)> = rows
                        .iter()
                        .zip(&changes)
                        .enumerate()
                        .filter(|(_, (_, c))| c.disposition == ChangeDisposition::WillChange)
                        .map(|(idx, (row, _))| (idx, row))
                        .collect();
                    let st_ref = st.as_str();
                    let et_ref = et.as_str();
                    let mut outcomes: Vec<(usize, Result<(), kctl_cloud::CloudError>)> =
                        stream::iter(to_apply)
                            .map(|(idx, row)| {
                                let client = Arc::clone(&client);
                                async move {
                                    let res = rds::apply_rds_maintenance(
                                        &client,
                                        &row.region,
                                        &row.project_id,
                                        &row.id,
                                        st_ref,
                                        et_ref,
                                    )
                                    .await;
                                    (idx, res)
                                }
                            })
                            .buffer_unordered(HWC_APPLY_CONCURRENCY)
                            .collect()
                            .await;
                    outcomes.sort_by_key(|(idx, _)| *idx);
                    for (_, res) in outcomes {
                        res?;
                    }
                }
            } else if scope.json {
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else {
                let mut table = Table::new();
                table.set_header([
                    "EP", "REGION", "NAME", "ENGINE", "FLAVOR", "STATUS", "MAINT",
                ]);
                for r in &rows {
                    table.add_row([
                        r.enterprise_project_id.as_str(),
                        r.region.as_str(),
                        r.name.as_str(),
                        r.engine.as_str(),
                        r.flavor.as_str(),
                        r.status.as_str(),
                        r.maintenance_window.as_str(),
                    ]);
                }
                println!("{table}");
            }
        }
    }
    Ok(())
}

async fn collect_ecs_servers(
    client: &HwcClient,
    regions: &[String],
    accounts: &[kctl_cloud::AccountNode],
) -> (Vec<ecs::EcsServerRow>, Vec<String>) {
    let mut pairs: Vec<(usize, String, String, String)> = Vec::new();
    for region in regions {
        let pid = client
            .project_id_for_region(region)
            .await
            .unwrap_or_else(|| region.clone());
        for acct in accounts {
            let idx = pairs.len();
            pairs.push((idx, region.clone(), pid.clone(), acct.id.clone()));
        }
    }

    let mut per_pair = stream::iter(pairs)
        .map(|(idx, region, pid, acct_id)| async move {
            let res = ecs::list_ecs_servers(client, &region, &pid, Some(&acct_id)).await;
            (idx, region, acct_id, res)
        })
        .buffer_unordered(HWC_READ_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;
    per_pair.sort_by_key(|(idx, _, _, _)| *idx);

    let mut rows = Vec::new();
    let mut warnings = Vec::new();
    for (_, region, acct_id, res) in per_pair {
        match res {
            Ok(mut list) => rows.append(&mut list),
            Err(e) => warnings.push(format!("{region}/{acct_id}: {}", e.message)),
        }
    }
    (rows, warnings)
}

async fn collect_rds_instances(
    client: &HwcClient,
    regions: &[String],
) -> (Vec<rds::HwcRdsRow>, Vec<String>) {
    let mut per_region = stream::iter(regions.iter().cloned().enumerate())
        .map(|(idx, region)| async move {
            let pid = client
                .project_id_for_region(&region)
                .await
                .unwrap_or_else(|| region.clone());
            let res = rds::list_rds_instances(client, &region, &pid).await;
            (idx, region, res)
        })
        .buffer_unordered(HWC_READ_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;
    per_region.sort_by_key(|(idx, _, _)| *idx);

    let mut rows = Vec::new();
    let mut warnings = Vec::new();
    for (_, region, res) in per_region {
        match res {
            Ok(mut list) => rows.append(&mut list),
            Err(e) => warnings.push(format!("{region}: {}", e.message)),
        }
    }
    (rows, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hwc_scope_args_build_scope_query() {
        let s = HwcScopeArgs {
            domain: Some("demo-domain".into()),
            ep: vec!["ep-1".into()],
            region: vec!["ap-southeast-2".into()],
            ..HwcScopeArgs::default()
        };
        let q = s.to_query(Some("0"));
        assert_eq!(q.provider, Some(CloudProvider::Hwc));
        assert_eq!(q.roots.len(), 2);

        let fallback = HwcScopeArgs::default().to_query(Some("0"));
        assert_eq!(fallback.roots.len(), 1);
    }

    #[tokio::test]
    async fn collect_ecs_servers_fans_out_across_regions_and_eps_deterministically() {
        use kctl_cloud::AccountNode;
        use kctl_cloud::http_pool::{HttpPoolOptions, build_http_client};
        use kctl_hwc::{HwcAuthMode, HwcAuthProvider};
        use std::collections::BTreeMap;
        use std::sync::Mutex;
        use std::time::{Duration, Instant};
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

        struct EcsResponder {
            arrivals: Arc<Mutex<Vec<Instant>>>,
        }

        impl Respond for EcsResponder {
            fn respond(&self, request: &Request) -> ResponseTemplate {
                self.arrivals.lock().unwrap().push(Instant::now());
                let p = request.url.path();
                if p.contains("/ap-southeast-1/") {
                    ResponseTemplate::new(200)
                        .set_delay(Duration::from_millis(90))
                        .set_body_json(serde_json::json!({
                            "servers": [{
                                "id": "ecs-1",
                                "name": "web-sg",
                                "status": "ACTIVE",
                                "enterprise_project_id": "ep-1",
                                "flavor": { "id": "s6.large.2" }
                            }]
                        }))
                } else if p.contains("/ap-southeast-2/") {
                    ResponseTemplate::new(403).set_body_json(serde_json::json!({
                        "error_code": "ECS.0001",
                        "error_msg": "denied"
                    }))
                } else {
                    ResponseTemplate::new(200)
                        .set_delay(Duration::from_millis(5))
                        .set_body_json(serde_json::json!({
                            "servers": [{
                                "id": "ecs-3",
                                "name": "web-bkk",
                                "status": "ACTIVE",
                                "enterprise_project_id": "ep-1",
                                "flavor": { "id": "s6.large.2" }
                            }]
                        }))
                }
            }
        }

        let server = MockServer::start().await;
        let arrivals = Arc::new(Mutex::new(Vec::new()));
        Mock::given(method("GET"))
            .respond_with(EcsResponder {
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
        let client = HwcClient::with_endpoint(http, auth, server.uri(), None);

        let regions = vec![
            "ap-southeast-1".into(),
            "ap-southeast-2".into(),
            "ap-southeast-3".into(),
        ];
        let accounts = vec![AccountNode {
            id: "ep-1".into(),
            aliases: vec![],
            display_name: "ep-1".into(),
            ancestry_path: vec![],
            ancestry_ids: vec![],
            tags: BTreeMap::new(),
            inferred_mode: None,
            status: "ACTIVE".into(),
            provider_data: serde_json::Value::Null,
        }];

        let (rows, warnings) = collect_ecs_servers(&client, &regions, &accounts).await;
        let names: Vec<&str> = rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["web-sg", "web-bkk"]);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("ap-southeast-2/ep-1"));

        let times = arrivals.lock().unwrap();
        assert_eq!(times.len(), 3);
        assert!(
            times[2].duration_since(times[0]) < Duration::from_millis(85),
            "expected concurrent HWC ECS fan-out, spread was {:?}",
            times[2].duration_since(times[0])
        );
    }
}
