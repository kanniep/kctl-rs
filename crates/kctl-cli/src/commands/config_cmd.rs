//! kctl config: init | show | set | use-profile (Python-kctl-compatible paths).
//! All file I/O is async via kctl-core (tokio::fs).

use std::process::ExitCode;

use clap::Subcommand;

use kctl_core::config::{
    self, active_profile, list_profiles, load_config, load_profile, write_config,
};
use kctl_core::paths;

#[derive(Subcommand)]
pub enum ConfigCommand {
    /// Create config.toml with portable defaults (never overwrites an existing file).
    Init,
    /// Show effective configuration, active profile and available profiles.
    Show {
        /// Machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Set a config key (defaults.* or artifact_registry.*).
    Set {
        /// Dotted key, e.g. defaults.quota_project.
        key: String,
        value: String,
    },
    /// Switch the active organization profile.
    UseProfile {
        /// Profile name (profiles/`<name>`.toml must exist).
        name: String,
    },
}

pub async fn dispatch(cmd: ConfigCommand) -> anyhow::Result<ExitCode> {
    match cmd {
        ConfigCommand::Init => {
            let path = paths::config_path();
            if tokio::fs::try_exists(&path).await.unwrap_or(false) {
                println!("config already exists: {}", path.display());
            } else {
                let written = write_config(&config::Config::default()).await?;
                println!("created {}", written.display());
            }
        }
        ConfigCommand::Show { json } => {
            let cfg = load_config().await?;
            let profile = active_profile(&cfg).await?;
            if json {
                let out = serde_json::json!({
                    "config": cfg,
                    "active_profile": profile,
                    "profiles": list_profiles().await,
                    "config_path": paths::config_path(),
                });
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!("# {}", paths::config_path().display());
                print!("{}", toml::to_string_pretty(&cfg)?);
                match &profile {
                    Some(p) => println!(
                        "\nactive profile: {} (org: {})",
                        p.name,
                        p.org_id.as_deref().unwrap_or("-")
                    ),
                    None => println!("\nactive profile: none"),
                }
                let names = list_profiles().await;
                if !names.is_empty() {
                    println!("available profiles: {}", names.join(", "));
                }
            }
        }
        ConfigCommand::Set { key, value } => {
            let mut cfg = load_config().await?;
            set_key(&mut cfg, &key, &value)?;
            let path = write_config(&cfg).await?;
            println!("set {key} = {value} ({})", path.display());
        }
        ConfigCommand::UseProfile { name } => {
            load_profile(&name).await?;
            let mut cfg = load_config().await?;
            cfg.defaults.profile = Some(name.clone());
            write_config(&cfg).await?;
            println!("active profile: {name}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn set_key(cfg: &mut config::Config, key: &str, value: &str) -> anyhow::Result<()> {
    let invalid = || {
        anyhow::anyhow!(
            "unknown config key {key:?}; valid keys: defaults.quota_project, defaults.region, \
             defaults.report_dir, defaults.update_check, defaults.profile, \
             artifact_registry.index_url, artifact_registry.binary_project, \
             artifact_registry.binary_location, artifact_registry.binary_repo"
        )
    };
    let Some((section, field)) = key.split_once('.') else {
        return Err(invalid());
    };
    let opt = || Some(value.to_string());
    match (section, field) {
        ("defaults", "quota_project") => cfg.defaults.quota_project = opt(),
        ("defaults", "region") => cfg.defaults.region = opt(),
        ("defaults", "report_dir") => cfg.defaults.report_dir = value.to_string(),
        ("defaults", "profile") => cfg.defaults.profile = opt(),
        ("defaults", "update_check") => {
            cfg.defaults.update_check = value.parse::<bool>().map_err(|_| {
                anyhow::anyhow!("defaults.update_check expects true/false, got {value:?}")
            })?;
        }
        ("artifact_registry", "index_url") => cfg.artifact_registry.index_url = opt(),
        ("artifact_registry", "binary_project") => cfg.artifact_registry.binary_project = opt(),
        ("artifact_registry", "binary_location") => cfg.artifact_registry.binary_location = opt(),
        ("artifact_registry", "binary_repo") => cfg.artifact_registry.binary_repo = opt(),
        _ => return Err(invalid()),
    }
    Ok(())
}
