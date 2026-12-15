//! kctl gcp resources: universal multi-scope exploration (CAI search lands in M1).

use std::sync::Arc;

use clap::{Args, Subcommand};

use kctl_core::config::{active_profile, default_mode_map, load_config, resolve_quota_project};
use kctl_core::scope::ScopeArgs;
use kctl_gcp::{GcpClient, ScopeResolver, TokenProvider};

use crate::render;

#[derive(Subcommand)]
pub enum GcpCommand {
    /// Universal multi-scope GCP resource exploration (Cloud Asset Inventory).
    Resources {
        #[command(subcommand)]
        cmd: ResourcesCommand,
    },
}

#[derive(Subcommand)]
pub enum ResourcesCommand {
    /// Print the resolved Org -> Folder -> Project hierarchy for a scope.
    Tree(TreeArgs),
}

#[derive(Args)]
pub struct TreeArgs {
    #[command(flatten)]
    pub scope: ScopeArgs,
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
        eprintln!("[warning] {}: {}", w.scope, w.message);
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&tree)?);
    } else {
        render::print_scope_tree(&tree, &spec);
    }
    Ok(())
}
