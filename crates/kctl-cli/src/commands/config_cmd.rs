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
    /// Set a config key (defaults.*, defaults.ai.*, or artifact_registry.*).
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
             defaults.ai.* (enabled, base_url, model, api_key_env, auth, backend, \
             vertex_project, vertex_location, timeout_secs, max_turns, max_output_tokens, \
             context_window, mask_keep_turns, compaction, reasoning_effort), \
             artifact_registry.index_url, artifact_registry.binary_project, \
             artifact_registry.binary_location, artifact_registry.binary_repo"
        )
    };
    let opt = || Some(value.to_string());
    if let Some(sub) = key.strip_prefix("defaults.ai.") {
        let ai = &mut cfg.defaults.ai;
        let bool_err = || anyhow::anyhow!("defaults.ai.{sub} expects true/false, got {value:?}");
        let num_err = || anyhow::anyhow!("defaults.ai.{sub} expects a number, got {value:?}");
        match sub {
            "enabled" => ai.enabled = value.parse().map_err(|_| bool_err())?,
            "base_url" => ai.base_url = value.to_string(),
            "model" => ai.model = value.to_string(),
            "api_key_env" => ai.api_key_env = value.to_string(),
            "auth" => {
                ai.auth = match value {
                    "api-key" => config::AiAuthMode::ApiKey,
                    "gcp-adc" => config::AiAuthMode::GcpAdc,
                    "none" => config::AiAuthMode::None,
                    _ => {
                        anyhow::bail!(
                            "defaults.ai.auth expects api-key | gcp-adc | none, got {value:?}"
                        )
                    }
                };
            }
            "backend" => {
                ai.backend = if value == "auto" { None } else { opt() };
            }
            "vertex_project" => ai.vertex_project = opt(),
            "vertex_location" => ai.vertex_location = value.to_string(),
            "timeout_secs" => ai.timeout_secs = value.parse().map_err(|_| num_err())?,
            "max_turns" => ai.max_turns = value.parse().map_err(|_| num_err())?,
            "max_output_tokens" => ai.max_output_tokens = value.parse().map_err(|_| num_err())?,
            "context_window" => ai.context_window = value.parse().map_err(|_| num_err())?,
            "mask_keep_turns" => ai.mask_keep_turns = value.parse().map_err(|_| num_err())?,
            "compaction" => ai.compaction = value.parse().map_err(|_| bool_err())?,
            "reasoning_effort" => {
                ai.reasoning_effort = if value == "none" { None } else { opt() };
            }
            _ => return Err(invalid()),
        }
        return Ok(());
    }
    let Some((section, field)) = key.split_once('.') else {
        return Err(invalid());
    };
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
