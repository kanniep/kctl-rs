//! kctl gcp resources: universal multi-scope exploration via CAI streaming.

use std::sync::Arc;

use clap::{Args, Subcommand};
use comfy_table::{Cell, Color, Table};
use owo_colors::OwoColorize;

use kctl_core::config::{
    active_profile, default_mode_map, infer_mode, load_config, resolve_quota_project,
};
use kctl_core::scope::ScopeArgs;
use kctl_gcp::{GcpClient, ScopeResolver, TokenProvider};
use kctl_resources::{CaiAdapter, CaiFilter, ResourceAdapter};

use crate::render;

#[derive(Subcommand)]
pub enum GcpCommand {
    /// Universal multi-scope GCP resource exploration (Cloud Asset Inventory).
    Resources {
        #[command(subcommand)]
        cmd: ResourcesCommand,
    },
    /// Cloud SQL fleet maintenance across org/folder/project scopes.
    Sql {
        #[command(subcommand)]
        cmd: crate::commands::ma::MaCommand,
    },
    /// Memorystore Redis fleet maintenance across org/folder/project scopes.
    #[command(alias = "memorystore")]
    Redis {
        #[command(subcommand)]
        cmd: crate::commands::ma::MaCommand,
    },
    /// AlloyDB fleet maintenance across org/folder/project scopes.
    #[command(name = "alloydb")]
    AlloyDb {
        #[command(subcommand)]
        cmd: crate::commands::ma::MaCommand,
    },
    /// IAM bindings, principal access dossiers, roles and service accounts.
    Iam {
        #[command(subcommand)]
        cmd: crate::commands::iam::IamCommand,
    },
    /// Cloud Run Services & Jobs: scaling, ingress/egress, labels, NAT audit.
    Run {
        #[command(subcommand)]
        cmd: crate::commands::run::RunCommand,
    },
    /// Curated metrics for run|sql|redis|alloydb across scopes (read-only).
    Metrics(crate::commands::obs::MetricsArgs),
    /// Resource-scoped log tail for run|sql|redis|alloydb (read-only).
    Logs(crate::commands::obs::LogsArgs),
    /// Root-cause investigation: alerts + error groups + slow traces.
    Investigate(crate::commands::investigate::InvestigateArgs),
    /// Top error groups (Error Reporting or ERROR-log fallback).
    Errors(crate::commands::investigate::ErrorsArgs),
    /// Open alerting incidents across projects.
    Alerts(crate::commands::investigate::AlertsArgs),
    /// Slow/recent trace search.
    Traces(crate::commands::investigate::TracesArgs),
    /// One trace waterfall (+ correlated logs with --logs).
    Trace(crate::commands::investigate::TraceArgs),
    /// Per-resource findings: why it is broken / what to know (read-only).
    Explain(crate::commands::explain::ExplainArgs),
    /// Multi-scope tool-calling operations & investigation agent (read-only / dry-run).
    Agent(crate::commands::agent::AgentArgs),
}

#[derive(Subcommand)]
pub enum ResourcesCommand {
    /// Print the resolved Org -> Folder -> Project hierarchy for a scope.
    Tree(TreeArgs),
    /// Search resources across org/folder/project scopes (streaming CAI).
    Search(SearchArgs),
}

#[derive(Args)]
pub struct TreeArgs {
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args)]
pub struct SearchArgs {
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Asset type filter, repeatable/CSV (e.g. run.googleapis.com/Service).
    #[arg(short = 't', long = "type", value_name = "ASSET_TYPE", value_delimiter = ',', num_args = 1..)]
    pub asset_types: Vec<String>,
    /// CAI query syntax (labels.env=pro, state:ACTIVE, displayName:api, ...).
    #[arg(short = 'q', long, value_name = "Q")]
    pub query: Option<String>,
    /// Filter by location/region (client-side).
    #[arg(long, value_name = "LOC")]
    pub location: Option<String>,
    /// Incremental text filter across name/type/project/location/labels.
    #[arg(long, value_name = "TEXT")]
    pub text: Option<String>,
    /// Max items (0 = unlimited). Streaming stops early at the limit.
    #[arg(long, default_value_t = 1000)]
    pub limit: usize,
    /// Machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Resolve the scope via CRM v3 and render the hierarchy (text or JSON).
pub async fn run_tree(args: &TreeArgs, quota_flag: Option<&str>) -> anyhow::Result<()> {
    let spec = args.scope.to_spec().await?;
    let cfg = load_config().await?;
    let profile = active_profile(&cfg).await?;
    let quota = resolve_quota_project(quota_flag, &cfg, profile.as_ref());
    let mode_map = profile
        .as_ref()
        .map(|p| p.mode_map())
        .unwrap_or_else(default_mode_map);

    let tokens = Arc::new(TokenProvider::new());
    let client = GcpClient::new(tokens, quota).await?;
    let tree = ScopeResolver::new(&client)
        .resolve(&spec, &mode_map)
        .await?;

    for w in &tree.warnings {
        eprintln!(
            "{}",
            format!("[warning] {}: {}", w.scope, w.message).yellow()
        );
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&tree)?);
    } else {
        render::print_scope_tree(&tree, &spec);
    }
    Ok(())
}

/// Stream searchAllResources across every CAI root of the scope.
pub async fn run_search(args: &SearchArgs, quota_flag: Option<&str>) -> anyhow::Result<()> {
    let spec = args.scope.to_spec().await?;
    let cfg = load_config().await?;
    let profile = active_profile(&cfg).await?;
    let quota = resolve_quota_project(quota_flag, &cfg, profile.as_ref());
    let mode_map = profile
        .as_ref()
        .map(|p| p.mode_map())
        .unwrap_or_else(default_mode_map);

    let tokens = Arc::new(TokenProvider::new());
    let client = GcpClient::new(tokens, quota).await?;
    let tree = ScopeResolver::new(&client)
        .resolve(&spec, &mode_map)
        .await?;
    let mut warnings: Vec<String> = tree
        .warnings
        .iter()
        .map(|w| format!("{}: {}", w.scope, w.message))
        .collect();

    let filter = CaiFilter {
        asset_types: args.asset_types.clone(),
        query: args.query.clone(),
        location: args.location.clone(),
        text: args.text.clone(),
        limit: if args.limit == 0 {
            None
        } else {
            Some(args.limit)
        },
    };
    let batch = CaiAdapter::default()
        .discover(&client, &tree, &filter, None)
        .await?;
    warnings.extend(batch.warnings);

    // env-mode is a project-suffix filter; CAI org/folder roots cannot apply it
    // server-side, so filter normalized assets client-side.
    let items: Vec<_> = match &spec.env_mode {
        Some(mode) => batch
            .items
            .into_iter()
            .filter(|a| infer_mode(&a.project, &mode_map).as_deref() == Some(mode.as_str()))
            .collect(),
        None => batch.items,
    };

    for w in &warnings {
        eprintln!("{}", format!("[warning] {w}").yellow());
    }
    if args.json {
        let out = serde_json::json!({
            "scope": spec.label(),
            "count": items.len(),
            "warnings": warnings,
            "items": items,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    let mut table = Table::new();
    table.set_header(["Project", "Type", "Location", "Name", "State"]);
    for a in &items {
        table.add_row([
            Cell::new(&a.project),
            Cell::new(short_type(&a.asset_type)).fg(Color::Cyan),
            Cell::new(&a.location),
            Cell::new(&a.name),
            Cell::new(&a.state),
        ]);
    }
    println!("{table}");
    println!(
        "{} resources — scope: {}{}",
        items.len(),
        spec.label(),
        spec.env_mode
            .as_ref()
            .map(|m| format!(" (mode: {m})"))
            .unwrap_or_default()
    );
    Ok(())
}

/// run.googleapis.com/Service -> run/Service (compact column).
fn short_type(asset_type: &str) -> String {
    match asset_type.split_once(".googleapis.com/") {
        Some((svc, kind)) => format!("{svc}/{kind}"),
        None => asset_type.to_string(),
    }
}
