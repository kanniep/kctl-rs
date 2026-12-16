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
}

pub async fn run_explain(args: ExplainArgs, quota: Option<&str>) -> anyhow::Result<()> {
    let service = parse_service(&args.service)?;
    let (client, tree) = setup(&args.scope, quota).await?;
    let (mon_base, log_base) = default_bases();
    let now_str = jiff::Timestamp::now().to_string();
    let names: Vec<String> = args.resource.iter().cloned().collect();

    let mut results: Vec<(String, Vec<Finding>)> = Vec::new();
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
                results.push((
                    r.full_name.clone(),
                    explain(&facts_from_run(r), &logs, &alerts, Some(&now_str)),
                ));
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
                results.push((
                    m.full_name.clone(),
                    explain(&facts_from_ma(m), &logs, &alerts, Some(&now_str)),
                ));
            }
        }
    }

    if results.is_empty() {
        anyhow::bail!("no {} resources found in scope", args.service);
    }

    if args.json {
        let out = serde_json::json!({
            "service": args.service,
            "resources": results.iter().map(|(d, f)| serde_json::json!({"resource": d, "findings": f})).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    for (display, findings) in &results {
        println!("{}", display.bold());
        if findings.is_empty() {
            println!("  {}", "no findings - resource looks healthy".green());
            continue;
        }
        let mut table = Table::new();
        table.set_header(["Severity", "Finding", "Detail", "Recommendation"]);
        for f in findings {
            let (label, color) = match f.severity {
                Severity::Critical => ("CRITICAL", Color::Red),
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
    }
    Ok(())
}
