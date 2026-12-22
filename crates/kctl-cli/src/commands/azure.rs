//! Scriptable Azure CLI subcommands: kctl azure resources|apps|postgres.
//!
//! Safe by default (dry-run unless --apply / --yes, respects --readonly),
//! multi-scope (--mg, -s/--sub, --rg), and machine-readable --json on stdout.

use std::sync::Arc;

use clap::{Args, Subcommand};
use comfy_table::Table;
use kctl_azure::services::{containerapps, postgres};
use kctl_azure::{AzureBackend, AzureClient};
use kctl_cloud::{ChangeDisposition, CloudProvider, CloudScopeQuery, ProviderBackend, ScopeRoot};
use kctl_core::config::{active_profile, load_config};

/// Shared Azure multi-subscription / Management Group scope flags.
#[derive(Debug, Clone, Args, Default)]
pub struct AzureScopeArgs {
    /// Azure Management Group ID (e.g. tenant root MG or child MG).
    #[arg(long, value_name = "MG_ID")]
    pub mg: Option<String>,
    /// Azure Subscription ID, repeatable.
    #[arg(short = 's', long = "sub", value_name = "SUBSCRIPTION_ID")]
    pub sub: Vec<String>,
    /// Optional Resource Group filter.
    #[arg(long, value_name = "RESOURCE_GROUP")]
    pub rg: Option<String>,
    /// Entra Tenant ID (overrides profile `[azure].tenant_id`).
    #[arg(long, value_name = "TENANT_ID")]
    pub tenant: Option<String>,
    /// Emit machine-readable JSON on stdout.
    #[arg(long)]
    pub json: bool,
}

impl AzureScopeArgs {
    pub fn to_query(&self, default_mg: Option<&str>) -> CloudScopeQuery {
        let mut roots = Vec::new();
        if let Some(mg) = &self.mg {
            roots.push(ScopeRoot::Root(mg.clone()));
        } else if self.sub.is_empty()
            && let Some(mg) = default_mg.filter(|s| !s.is_empty())
        {
            roots.push(ScopeRoot::Root(mg.to_string()));
        }
        for s in &self.sub {
            roots.push(ScopeRoot::Unit(s.clone()));
        }
        let accessible = roots.is_empty();
        CloudScopeQuery {
            provider: Some(CloudProvider::Azure),
            roots,
            regions: vec![],
            env_mode: None,
            recursive: true,
            accessible,
        }
    }
}

/// Top-level kctl azure subcommands.
#[derive(Debug, Subcommand)]
pub enum AzureCommand {
    /// Search Azure resources across Management Groups or Subscriptions via Resource Graph.
    Resources {
        #[command(flatten)]
        scope: AzureScopeArgs,
    },
    /// Inspect or scale Azure Container Apps (dry-run by default).
    Apps {
        #[command(flatten)]
        scope: AzureScopeArgs,
        /// Desired min replicas (computes dry-run diff unless --apply is set).
        #[arg(long)]
        min_replicas: Option<u32>,
        /// Desired max replicas (computes dry-run diff unless --apply is set).
        #[arg(long)]
        max_replicas: Option<u32>,
        /// Apply planned mutations (default is dry-run).
        #[arg(long, alias = "yes")]
        apply: bool,
    },
    /// Inspect or update maintenance windows on Azure PostgreSQL Flexible Servers (dry-run by default).
    Postgres {
        #[command(flatten)]
        scope: AzureScopeArgs,
        /// Maintenance window day of week (0=Sun .. 6=Sat).
        #[arg(long)]
        day: Option<u8>,
        /// Maintenance window start hour (0..23 UTC).
        #[arg(long)]
        hour: Option<u8>,
        /// Maintenance window start minute (0..59).
        #[arg(long, default_value_t = 0)]
        minute: u8,
        /// Apply planned mutations (default is dry-run).
        #[arg(long, alias = "yes")]
        apply: bool,
    },
}

/// Execute a kctl azure subcommand.
pub async fn run(cmd: AzureCommand, readonly: bool) -> anyhow::Result<()> {
    let cfg = load_config().await.unwrap_or_default();
    let az_cfg = active_profile(&cfg)
        .await
        .ok()
        .flatten()
        .map(|p| p.azure)
        .unwrap_or_default();

    match cmd {
        AzureCommand::Resources { scope } => {
            let tenant = scope.tenant.clone().or(az_cfg.tenant_id.clone());
            let client = Arc::new(AzureClient::new(tenant, None).await?);
            let backend = AzureBackend::new(client, az_cfg.exclude_subscriptions.clone());
            let tree = backend
                .resolve_scope(&scope.to_query(az_cfg.default_management_group.as_deref()))
                .await?;
            let batch = backend.discover_view("arg", &tree).await?;
            if scope.json {
                let raw: Vec<&serde_json::Value> = batch.rows.iter().map(|r| r.raw()).collect();
                println!("{}", serde_json::to_string_pretty(&raw)?);
            } else {
                let mut table = Table::new();
                table.set_header(["SUBSCRIPTION", "LOCATION", "TYPE", "NAME"]);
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
        AzureCommand::Apps {
            scope,
            min_replicas,
            max_replicas,
            apply,
        } => {
            if apply && readonly {
                anyhow::bail!("--apply is forbidden when --readonly is active");
            }
            let tenant = scope.tenant.clone().or(az_cfg.tenant_id.clone());
            let client = Arc::new(AzureClient::new(tenant, None).await?);
            let backend = AzureBackend::new(Arc::clone(&client), az_cfg.exclude_subscriptions);
            let tree = backend
                .resolve_scope(&scope.to_query(az_cfg.default_management_group.as_deref()))
                .await?;

            let mut rows = Vec::new();
            for acct in &tree.accounts {
                match containerapps::list_container_apps(&client, &acct.id, scope.rg.as_deref())
                    .await
                {
                    Ok(mut list) => rows.append(&mut list),
                    Err(e) => eprintln!("warning: sub {}: {}", acct.id, e.message),
                }
            }

            if let (Some(min_r), Some(max_r)) = (min_replicas, max_replicas) {
                let changes = containerapps::plan_scale_container_apps(&rows, min_r, max_r);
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
                    for c in &changes {
                        if c.disposition == ChangeDisposition::WillChange {
                            containerapps::apply_scale_container_app(
                                &client,
                                &c.resource_id.full_name,
                                min_r,
                                max_r,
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
                    "SUBSCRIPTION",
                    "RESOURCE GROUP",
                    "NAME",
                    "LOCATION",
                    "STATE",
                    "MIN/MAX",
                ]);
                for r in &rows {
                    table.add_row([
                        r.subscription_id.as_str(),
                        r.resource_group.as_str(),
                        r.name.as_str(),
                        r.location.as_str(),
                        r.provisioning_state.as_str(),
                        &format!(
                            "{}/{}",
                            r.min_replicas
                                .map(|v| v.to_string())
                                .unwrap_or_else(|| "-".into()),
                            r.max_replicas
                                .map(|v| v.to_string())
                                .unwrap_or_else(|| "-".into()),
                        ),
                    ]);
                }
                println!("{table}");
            }
        }
        AzureCommand::Postgres {
            scope,
            day,
            hour,
            minute,
            apply,
        } => {
            if apply && readonly {
                anyhow::bail!("--apply is forbidden when --readonly is active");
            }
            let tenant = scope.tenant.clone().or(az_cfg.tenant_id.clone());
            let client = Arc::new(AzureClient::new(tenant, None).await?);
            let backend = AzureBackend::new(Arc::clone(&client), az_cfg.exclude_subscriptions);
            let tree = backend
                .resolve_scope(&scope.to_query(az_cfg.default_management_group.as_deref()))
                .await?;

            let mut rows = Vec::new();
            for acct in &tree.accounts {
                match postgres::list_postgres_servers(&client, &acct.id, scope.rg.as_deref()).await
                {
                    Ok(mut list) => rows.append(&mut list),
                    Err(e) => eprintln!("warning: sub {}: {}", acct.id, e.message),
                }
            }

            if let (Some(d), Some(h)) = (day, hour) {
                let changes = postgres::plan_postgres_maintenance(&rows, d, h, minute);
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
                    for c in &changes {
                        if c.disposition == ChangeDisposition::WillChange {
                            postgres::apply_postgres_maintenance(
                                &client,
                                &c.resource_id.full_name,
                                d,
                                h,
                                minute,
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
                    "SUBSCRIPTION",
                    "RESOURCE GROUP",
                    "NAME",
                    "LOCATION",
                    "VER",
                    "SKU",
                    "STATE",
                    "MAINTENANCE",
                ]);
                for r in &rows {
                    table.add_row([
                        r.subscription_id.as_str(),
                        r.resource_group.as_str(),
                        r.name.as_str(),
                        r.location.as_str(),
                        r.version.as_str(),
                        r.sku.as_str(),
                        r.state.as_str(),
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
    fn azure_scope_args_build_scope_query() {
        let s = AzureScopeArgs {
            mg: Some("mg-root".into()),
            sub: vec!["sub-1".into(), "sub-2".into()],
            ..AzureScopeArgs::default()
        };
        let q = s.to_query(None);
        assert_eq!(q.provider, Some(CloudProvider::Azure));
        assert_eq!(q.roots.len(), 3);

        let fallback = AzureScopeArgs::default().to_query(Some("mg-default"));
        assert_eq!(fallback.roots.len(), 1);
    }
}
