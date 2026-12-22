//! Scriptable Huawei Cloud CLI subcommands: kctl hwc resources|ecs|rds.
//!
//! Safe by default (dry-run unless --apply / --yes, respects --readonly),
//! multi-scope (--domain, --ep, -r/--region), and machine-readable --json on stdout.

use std::sync::Arc;

use clap::{Args, Subcommand, ValueEnum};
use comfy_table::Table;
use kctl_cloud::{ChangeDisposition, CloudProvider, CloudScopeQuery, ProviderBackend, ScopeRoot};
use kctl_core::config::{active_profile, load_config};
use kctl_hwc::services::{ecs, rds};
use kctl_hwc::{HwcBackend, HwcClient};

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

            let mut rows = Vec::new();
            for region in &regions {
                let pid = client
                    .project_id_for_region(region)
                    .await
                    .unwrap_or_else(|| region.clone());
                for acct in &tree.accounts {
                    match ecs::list_ecs_servers(&client, region, &pid, Some(&acct.id)).await {
                        Ok(mut list) => rows.append(&mut list),
                        Err(e) => eprintln!("warning: {region}/{}: {}", acct.id, e.message),
                    }
                }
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
                    for (row, c) in rows.iter().zip(&changes) {
                        if c.disposition == ChangeDisposition::WillChange {
                            let _ = ecs::apply_ecs_action(
                                &client,
                                &row.region,
                                &row.project_id,
                                &row.id,
                                act,
                            )
                            .await?;
                        }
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

            let mut rows = Vec::new();
            for region in &regions {
                let pid = client
                    .project_id_for_region(region)
                    .await
                    .unwrap_or_else(|| region.clone());
                match rds::list_rds_instances(&client, region, &pid).await {
                    Ok(mut list) => rows.append(&mut list),
                    Err(e) => eprintln!("warning: {region}: {}", e.message),
                }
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
                    for (row, c) in rows.iter().zip(&changes) {
                        if c.disposition == ChangeDisposition::WillChange {
                            rds::apply_rds_maintenance(
                                &client,
                                &row.region,
                                &row.project_id,
                                &row.id,
                                &st,
                                &et,
                            )
                            .await?;
                        }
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
}
