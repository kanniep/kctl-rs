//! kctl gcp explain: per-resource "why is it broken / what should I know".
//!
//! Discovers real resources, fetches recent logs + firing alerts, and ranks
//! deterministic findings (pure kctl_resources::explain). Read-only.

use clap::Args;
use comfy_table::{Cell, Color, Table};
use owo_colors::OwoColorize;

use kctl_core::scope::ScopeArgs;
use kctl_gcp::monitoring::list_alerts;
use kctl_resources::cloudrun::{CloudRunAdapter, RunFilter};
use kctl_resources::maintenance::{MaFilter, MaintenanceAdapter, ServiceKind};
use kctl_resources::observability::{
    ObsService, default_bases, fetch_logs, target_from_ma, target_from_run,
};
use kctl_resources::{Finding, ResourceAdapter, Severity, explain, facts_from_ma, facts_from_run};

use super::obs::{parse_service, setup};

#[derive(Args)]
pub struct ExplainArgs {
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Service: run | sql | redis | alloydb.
    #[arg(long, default_value = "run")]
    pub service: String,
    /// Restrict to one resource name (else all discovered in scope).
    #[arg(long)]
    pub resource: Option<String>,
    /// Max log entries to scan per resource.
    #[arg(long, default_value_t = 200)]
    pub limit: usize,
    /// Emit JSON.
    #[arg(long)]
    pub json: bool,
    /// Append LLM narration (requires [defaults.ai] enabled + API key).
    #[arg(long)]
    pub ai: bool,
}

pub async fn run_explain(args: ExplainArgs, quota: Option<&str>) -> anyhow::Result<()> {
    let service = parse_service(&args.service)?;
    let (client, tree) = setup(&args.scope, quota).await?;
    let (mon_base, log_base) = default_bases();
    let now_str = jiff::Timestamp::now().to_string();
    let names: Vec<String> = args.resource.iter().cloned().collect();

    let ai_client = if args.ai {
        let cfg = kctl_core::config::load_config().await?;
        Some(
            kctl_ai::Client::build(
                &cfg.defaults.ai,
                Some(client.tokens()),
                client.quota_project(),
            )
            .await?,
        )
    } else {
        None
    };

    let mut results: Vec<(String, Vec<Finding>, Option<String>)> = Vec::new();
    match service {
        ObsService::Run => {
            let filter = RunFilter {
                names,
                ..Default::default()
            };
            let batch = CloudRunAdapter::new()
                .discover(&client, &tree, &filter, None)
                .await?;
            for r in &batch.items {
                let target = target_from_run(r);
                let logs = fetch_logs(&client, &log_base, &target, None, None, args.limit).await?;
                let alerts = list_alerts(&client, &mon_base, &r.project, None, 100).await?;
                let facts = facts_from_run(r);
                let findings = explain(&facts, &logs, &alerts, Some(&now_str));
                let narration = match &ai_client {
                    Some(ac) => Some(kctl_ai::explain::narrate(ac, &facts, &findings).await?),
                    None => None,
                };
                results.push((r.full_name.clone(), findings, narration));
            }
        }
        ma => {
            let sk = match ma {
                ObsService::Sql => ServiceKind::Sql,
                ObsService::Redis => ServiceKind::Redis,
                _ => ServiceKind::AlloyDb,
            };
            let filter = MaFilter {
                instances: names,
                ..Default::default()
            };
            let batch = MaintenanceAdapter::new(sk)
                .discover(&client, &tree, &filter, None)
                .await?;
            for m in &batch.items {
                let target = target_from_ma(m);
                let logs = fetch_logs(&client, &log_base, &target, None, None, args.limit).await?;
                let alerts = list_alerts(&client, &mon_base, &m.project, None, 100).await?;
                let facts = facts_from_ma(m);
                let findings = explain(&facts, &logs, &alerts, Some(&now_str));
                let narration = match &ai_client {
                    Some(ac) => Some(kctl_ai::explain::narrate(ac, &facts, &findings).await?),
                    None => None,
                };
                results.push((m.full_name.clone(), findings, narration));
            }
        }
    }

    if results.is_empty() {
        anyhow::bail!("no {} resources found in scope", args.service);
    }

    if args.json {
        let out = serde_json::json!({
            "service": args.service,
            "resources": results.iter().map(|(d, f, n)| serde_json::json!({"resource": d, "findings": f, "narration": n})).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    for (display, findings, narration) in &results {
        println!("{}", display.bold());
        if findings.is_empty() {
            println!("  {}", "no findings - resource looks healthy".green());
            if let Some(n) = narration {
                println!("{}", "AI narration:".bold());
                println!("{n}");
            }
            continue;
        }
        let mut table = Table::new();
        table.set_header(["Severity", "Finding", "Detail", "Recommendation"]);
        for f in findings {
            let (label, color) = match f.severity {
                Severity::Critical => ("CRITICAL", Color::Red),
                Severity::High => ("HIGH", Color::Red),
                Severity::Medium => ("MEDIUM", Color::Yellow),
                Severity::Warning => ("WARNING", Color::Yellow),
                Severity::Info => ("INFO", Color::Cyan),
            };
            table.add_row([
                Cell::new(label).fg(color),
                Cell::new(f.title.as_str()),
                Cell::new(f.detail.as_str()),
                Cell::new(f.recommendation.as_str()),
            ]);
        }
        println!("{table}");
        if let Some(n) = narration {
            println!("{}", "AI narration:".bold());
            println!("{n}");
        }
    }
    Ok(())
}
