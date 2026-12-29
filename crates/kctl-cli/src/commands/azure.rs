//! Scriptable Azure CLI subcommands: kctl azure resources|apps|postgres.
//!
//! Safe by default (dry-run unless --apply / --yes, respects --readonly),
//! multi-scope (--mg, -s/--sub, --rg), and machine-readable --json on stdout.

use std::sync::Arc;

use clap::{Args, Subcommand};
use comfy_table::Table;
use futures::stream::{self, StreamExt};
use kctl_azure::services::{containerapps, postgres};
use kctl_azure::{AzureBackend, AzureClient};
use kctl_cloud::{ChangeDisposition, CloudProvider, CloudScopeQuery, ProviderBackend, ScopeRoot};
use kctl_core::config::{active_profile, load_config};

/// Bounded concurrent fan-out for Azure CLI multi-subscription reads.
const AZURE_READ_CONCURRENCY: usize = 16;
/// Bounded concurrent fan-out for Azure CLI mutations.
const AZURE_APPLY_CONCURRENCY: usize = 4;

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

            let (rows, warnings) =
                collect_container_apps(&client, &tree.accounts, scope.rg.as_deref()).await;
            for w in &warnings {
                eprintln!("warning: {w}");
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
                    let to_apply: Vec<(usize, &kctl_cloud::PlannedChange)> = changes
                        .iter()
                        .enumerate()
                        .filter(|(_, c)| c.disposition == ChangeDisposition::WillChange)
                        .collect();
                    let mut outcomes: Vec<(usize, Result<(), kctl_cloud::CloudError>)> =
                        stream::iter(to_apply)
                            .map(|(idx, c)| {
                                let client = Arc::clone(&client);
                                async move {
                                    let res = containerapps::apply_scale_container_app(
                                        &client,
                                        &c.resource_id.full_name,
                                        min_r,
                                        max_r,
                                    )
                                    .await;
                                    (idx, res)
                                }
                            })
                            .buffer_unordered(AZURE_APPLY_CONCURRENCY)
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

            let (rows, warnings) =
                collect_postgres_servers(&client, &tree.accounts, scope.rg.as_deref()).await;
            for w in &warnings {
                eprintln!("warning: {w}");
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
                    let to_apply: Vec<(usize, &kctl_cloud::PlannedChange)> = changes
                        .iter()
                        .enumerate()
                        .filter(|(_, c)| c.disposition == ChangeDisposition::WillChange)
                        .collect();
                    let mut outcomes: Vec<(usize, Result<(), kctl_cloud::CloudError>)> =
                        stream::iter(to_apply)
                            .map(|(idx, c)| {
                                let client = Arc::clone(&client);
                                async move {
                                    let res = postgres::apply_postgres_maintenance(
                                        &client,
                                        &c.resource_id.full_name,
                                        d,
                                        h,
                                        minute,
                                    )
                                    .await;
                                    (idx, res)
                                }
                            })
                            .buffer_unordered(AZURE_APPLY_CONCURRENCY)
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

async fn collect_container_apps(
    client: &AzureClient,
    accounts: &[kctl_cloud::AccountNode],
    rg: Option<&str>,
) -> (Vec<containerapps::ContainerAppRow>, Vec<String>) {
    let mut per_sub = stream::iter(accounts.iter().enumerate())
        .map(|(idx, acct)| async move {
            let res = containerapps::list_container_apps(client, &acct.id, rg).await;
            (idx, acct.id.as_str(), res)
        })
        .buffer_unordered(AZURE_READ_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;
    per_sub.sort_by_key(|(idx, _, _)| *idx);
    let mut rows = Vec::new();
    let mut warnings = Vec::new();
    for (_, sub_id, res) in per_sub {
        match res {
            Ok(mut list) => rows.append(&mut list),
            Err(e) => warnings.push(format!("sub {sub_id}: {}", e.message)),
        }
    }
    (rows, warnings)
}

async fn collect_postgres_servers(
    client: &AzureClient,
    accounts: &[kctl_cloud::AccountNode],
    rg: Option<&str>,
) -> (Vec<postgres::PostgresServerRow>, Vec<String>) {
    let mut per_sub = stream::iter(accounts.iter().enumerate())
        .map(|(idx, acct)| async move {
            let res = postgres::list_postgres_servers(client, &acct.id, rg).await;
            (idx, acct.id.as_str(), res)
        })
        .buffer_unordered(AZURE_READ_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;
    per_sub.sort_by_key(|(idx, _, _)| *idx);
    let mut rows = Vec::new();
    let mut warnings = Vec::new();
    for (_, sub_id, res) in per_sub {
        match res {
            Ok(mut list) => rows.append(&mut list),
            Err(e) => warnings.push(format!("sub {sub_id}: {}", e.message)),
        }
    }
    (rows, warnings)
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

    #[tokio::test]
    async fn collect_container_apps_fans_out_deterministically_with_partial_error() {
        use kctl_azure::AzureTokenProvider;
        use kctl_cloud::AccountNode;
        use kctl_cloud::http_pool::{HttpPoolOptions, build_http_client};
        use std::collections::BTreeMap;
        use std::sync::Mutex;
        use std::time::{Duration, Instant};
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

        struct SubResponder {
            arrivals: Arc<Mutex<Vec<Instant>>>,
        }

        impl Respond for SubResponder {
            fn respond(&self, request: &Request) -> ResponseTemplate {
                self.arrivals.lock().unwrap().push(Instant::now());
                let p = request.url.path();
                if p.contains("/sub-slow/") {
                    ResponseTemplate::new(200)
                        .set_delay(Duration::from_millis(90))
                        .set_body_json(serde_json::json!({
                            "value": [{
                                "id": "/subscriptions/sub-slow/resourceGroups/rg-1/providers/Microsoft.App/containerApps/app-slow",
                                "name": "app-slow",
                                "location": "eastus",
                                "properties": { "provisioningState": "Succeeded" }
                            }]
                        }))
                } else if p.contains("/sub-denied/") {
                    ResponseTemplate::new(403).set_body_json(serde_json::json!({
                        "error": { "code": "AuthorizationFailed", "message": "denied" }
                    }))
                } else {
                    ResponseTemplate::new(200)
                        .set_delay(Duration::from_millis(5))
                        .set_body_json(serde_json::json!({
                            "value": [{
                                "id": "/subscriptions/sub-fast/resourceGroups/rg-1/providers/Microsoft.App/containerApps/app-fast",
                                "name": "app-fast",
                                "location": "westus",
                                "properties": { "provisioningState": "Succeeded" }
                            }]
                        }))
                }
            }
        }

        let server = MockServer::start().await;
        let arrivals = Arc::new(Mutex::new(Vec::new()));
        Mock::given(method("GET"))
            .respond_with(SubResponder {
                arrivals: Arc::clone(&arrivals),
            })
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

        let mk = |id: &str| AccountNode {
            id: id.into(),
            aliases: vec![],
            display_name: id.into(),
            ancestry_path: vec![],
            ancestry_ids: vec![],
            tags: BTreeMap::new(),
            inferred_mode: None,
            status: "Enabled".into(),
            provider_data: serde_json::Value::Null,
        };
        let accounts = vec![mk("sub-slow"), mk("sub-denied"), mk("sub-fast")];

        let (rows, warnings) = collect_container_apps(&client, &accounts, None).await;
        let names: Vec<&str> = rows.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["app-slow", "app-fast"]);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("sub-denied"));

        let times = arrivals.lock().unwrap();
        assert_eq!(times.len(), 3);
        assert!(
            times[2].duration_since(times[0]) < Duration::from_millis(85),
            "expected concurrent Azure sub fan-out, spread was {:?}",
            times[2].duration_since(times[0])
        );
    }
}
