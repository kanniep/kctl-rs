//! kctl gcp metrics|logs: read-only observability for the four explorer services.
//!
//! Curated per-service metric sets (no MQL) + resource-scoped log tails, reusing
//! the multi-scope discovery adapters. --json everywhere (CLI parity invariant).

use clap::Args;
use comfy_table::{Cell, Color, Table};
use futures::stream::{self, StreamExt};
use owo_colors::OwoColorize;

use kctl_core::config::{active_profile, default_mode_map, load_config, resolve_quota_project};
use kctl_core::scope::ScopeArgs;
use kctl_gcp::{GcpClient, ScopeResolver, TokenProvider};
use kctl_resources::cloudrun::RunFilter;
use kctl_resources::maintenance::MaFilter;
use kctl_resources::observability::{
    self, ObsService, ObsTarget, Range, fetch_logs, fetch_metrics, target_from_ma, target_from_run,
};
use kctl_resources::{CloudRunAdapter, MaintenanceAdapter, ResourceAdapter, ServiceKind};

/// Bounded concurrent fan-out for per-resource metrics and logs queries.
const OBS_CONCURRENCY: usize = 8;

#[derive(Args, Clone)]
pub struct MetricsArgs {
    /// Service: run | sql | redis | alloydb.
    pub service: String,
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Restrict to one resource name (else all discovered in scope).
    #[arg(long, value_name = "NAME")]
    pub resource: Option<String>,
    /// Time range: 1h | 6h | 24h | 7d.
    #[arg(long, default_value = "1h")]
    pub range: String,
    /// Machine-readable JSON output (full series).
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Clone)]
pub struct LogsArgs {
    /// Service: run | sql | redis | alloydb.
    pub service: String,
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Restrict to one resource name (else all discovered in scope).
    #[arg(long, value_name = "NAME")]
    pub resource: Option<String>,
    /// Severity floor: DEBUG|INFO|WARNING|ERROR|CRITICAL.
    #[arg(long)]
    pub severity: Option<String>,
    /// Full-text filter across payloads.
    #[arg(long)]
    pub text: Option<String>,
    /// Max entries per resource.
    #[arg(long, default_value_t = 50)]
    pub limit: usize,
    /// Machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

pub(crate) fn parse_service(s: &str) -> anyhow::Result<ObsService> {
    match s.trim().to_lowercase().as_str() {
        "run" | "cloudrun" => Ok(ObsService::Run),
        "sql" | "cloudsql" => Ok(ObsService::Sql),
        "redis" | "memorystore" => Ok(ObsService::Redis),
        "alloydb" => Ok(ObsService::AlloyDb),
        other => anyhow::bail!("unknown service {other:?} (run|sql|redis|alloydb)"),
    }
}

pub(crate) async fn discover_targets(
    service: ObsService,
    client: &GcpClient,
    tree: &kctl_core::scope::ScopeTree,
    resource: Option<&str>,
) -> anyhow::Result<Vec<ObsTarget>> {
    let names: Vec<String> = resource.map(|r| vec![r.to_string()]).unwrap_or_default();
    let targets = match service {
        ObsService::Run => {
            let filter = RunFilter {
                names,
                ..Default::default()
            };
            let batch = CloudRunAdapter::new()
                .discover(client, tree, &filter, None)
                .await?;
            batch.items.iter().map(target_from_run).collect::<Vec<_>>()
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
                .discover(client, tree, &filter, None)
                .await?;
            batch.items.iter().map(target_from_ma).collect::<Vec<_>>()
        }
    };
    Ok(targets)
}

pub(crate) async fn setup(
    scope: &ScopeArgs,
    quota_flag: Option<&str>,
) -> anyhow::Result<(GcpClient, kctl_core::scope::ScopeTree)> {
    let cfg = load_config().await?;
    let profile = active_profile(&cfg).await?;
    let quota = resolve_quota_project(quota_flag, &cfg, profile.as_ref());
    let mode_map = profile
        .as_ref()
        .map(|p| p.mode_map())
        .unwrap_or_else(default_mode_map);
    let client = GcpClient::new(std::sync::Arc::new(TokenProvider::new()), quota).await?;
    let spec = scope.to_spec().await?;
    let tree = ScopeResolver::new(&client)
        .resolve(&spec, &mode_map)
        .await?;
    for w in &tree.warnings {
        eprintln!(
            "{}",
            format!("[warning] {}: {}", w.scope, w.message).yellow()
        );
    }
    Ok((client, tree))
}

fn sparkline(points: &[observability::MetricPoint]) -> String {
    const BLOCKS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    if points.is_empty() {
        return "-".into();
    }
    let vals: Vec<f64> = points.iter().map(|p| p.value).collect();
    let min = vals.iter().cloned().fold(f64::INFINITY, f64::min);
    let max = vals.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
    let span = (max - min).max(1e-9);
    vals.iter()
        .map(|v| {
            let idx = (((v - min) / span) * 7.0).round() as usize;
            BLOCKS[idx.min(7)]
        })
        .collect()
}

fn fmt_val(v: Option<f64>, unit: &str) -> String {
    match v {
        Some(x) if unit == "B" => format!("{:.0}", x),
        Some(x) => format!("{:.2}", x),
        None => "-".into(),
    }
}

async fn fetch_metrics_for_targets<'a>(
    client: &GcpClient,
    mon_base: &str,
    targets: &'a [ObsTarget],
    range: Range,
    now: jiff::Timestamp,
) -> anyhow::Result<Vec<(&'a ObsTarget, Vec<observability::MetricSeries>)>> {
    let mut per_target = stream::iter(targets.iter().enumerate())
        .map(|(idx, t)| async move {
            let res = fetch_metrics(client, mon_base, t, range, now).await;
            (idx, t, res)
        })
        .buffer_unordered(OBS_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;
    per_target.sort_by_key(|(idx, _, _)| *idx);
    let mut out = Vec::with_capacity(per_target.len());
    for (_, t, res) in per_target {
        out.push((t, res?));
    }
    Ok(out)
}

async fn fetch_logs_for_targets<'a>(
    client: &GcpClient,
    log_base: &str,
    targets: &'a [ObsTarget],
    severity: Option<&str>,
    text: Option<&str>,
    limit: usize,
) -> anyhow::Result<Vec<(&'a ObsTarget, Vec<kctl_gcp::logging::LogEntry>)>> {
    let mut per_target = stream::iter(targets.iter().enumerate())
        .map(|(idx, t)| async move {
            let res = fetch_logs(client, log_base, t, severity, text, limit).await;
            (idx, t, res)
        })
        .buffer_unordered(OBS_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;
    per_target.sort_by_key(|(idx, _, _)| *idx);
    let mut out = Vec::with_capacity(per_target.len());
    for (_, t, res) in per_target {
        out.push((t, res?));
    }
    Ok(out)
}

pub async fn run_metrics(args: MetricsArgs, quota_flag: Option<&str>) -> anyhow::Result<()> {
    let service = parse_service(&args.service)?;
    let range = Range::parse(&args.range).map_err(|e| anyhow::anyhow!(e))?;
    let (client, tree) = setup(&args.scope, quota_flag).await?;
    let targets = discover_targets(service, &client, &tree, args.resource.as_deref()).await?;
    if targets.is_empty() {
        anyhow::bail!("no {} resources found in scope", args.service);
    }
    let (mon_base, _) = observability::default_bases();
    let now = jiff::Timestamp::now();
    let resources = fetch_metrics_for_targets(&client, &mon_base, &targets, range, now).await?;

    if args.json {
        let out = serde_json::json!({
            "service": args.service, "range": range.label(),
            "resources": resources.iter().map(|(t, s)| serde_json::json!({
                "display": t.display, "project": t.project, "location": t.location,
                "resource_type": t.resource_type, "metrics": s,
            })).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    if resources.len() == 1 {
        let (t, series) = &resources[0];
        println!(
            "{} — {} (range {})",
            t.display,
            t.resource_type,
            range.label()
        );
        let mut table = Table::new();
        table.set_header(["Metric", "Current", "Min", "Max", "Unit", "Trend"]);
        for s in series {
            let vals: Vec<f64> = s.points.iter().map(|p| p.value).collect();
            let min = vals.iter().cloned().reduce(f64::min);
            let max = vals.iter().cloned().reduce(f64::max);
            table.add_row([
                Cell::new(&s.title),
                Cell::new(fmt_val(s.current, &s.unit)).fg(Color::Green),
                Cell::new(fmt_val(min, &s.unit)),
                Cell::new(fmt_val(max, &s.unit)),
                Cell::new(&s.unit),
                Cell::new(sparkline(&s.points)),
            ]);
        }
        println!("{table}");
    } else {
        let defs = observability::metric_set(service);
        let mut header = vec!["Resource".to_string()];
        header.extend(defs.iter().map(|d| d.title.to_string()));
        let mut table = Table::new();
        table.set_header(header);
        for (t, series) in &resources {
            let mut row = vec![Cell::new(&t.display)];
            for d in defs {
                let cur = series
                    .iter()
                    .find(|s| s.key == d.key)
                    .and_then(|s| s.current);
                row.push(Cell::new(fmt_val(cur, d.unit)));
            }
            table.add_row(row);
        }
        println!("{table}");
        println!(
            "{} resources — current values (range {})",
            resources.len(),
            range.label()
        );
    }
    Ok(())
}

pub async fn run_logs(args: LogsArgs, quota_flag: Option<&str>) -> anyhow::Result<()> {
    let service = parse_service(&args.service)?;
    let (client, tree) = setup(&args.scope, quota_flag).await?;
    let targets = discover_targets(service, &client, &tree, args.resource.as_deref()).await?;
    if targets.is_empty() {
        anyhow::bail!("no {} resources found in scope", args.service);
    }
    let (_, log_base) = observability::default_bases();
    let all = fetch_logs_for_targets(
        &client,
        &log_base,
        &targets,
        args.severity.as_deref(),
        args.text.as_deref(),
        args.limit,
    )
    .await?;

    if args.json {
        let out = serde_json::json!({
            "service": args.service,
            "resources": all.iter().map(|(t, e)| serde_json::json!({
                "display": t.display, "project": t.project, "entries": e,
            })).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    let mut table = Table::new();
    table.set_header(["Resource", "Timestamp", "Severity", "Message"]);
    for (t, entries) in &all {
        for e in entries {
            let color = match e.severity.as_str() {
                "ERROR" | "CRITICAL" | "ALERT" | "EMERGENCY" => Color::Red,
                "WARNING" => Color::Yellow,
                "INFO" | "NOTICE" => Color::Green,
                _ => Color::DarkGrey,
            };
            let msg: String = e.message.chars().take(100).collect();
            table.add_row([
                Cell::new(&t.display),
                Cell::new(&e.timestamp),
                Cell::new(&e.severity).fg(color),
                Cell::new(msg),
            ]);
        }
    }
    println!("{table}");
    let total: usize = all.iter().map(|(_, e)| e.len()).sum();
    println!("{total} entries across {} resources", all.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    #[tokio::test]
    async fn fetch_logs_fans_out_across_targets_preserving_deterministic_order() {
        struct LogResponder {
            arrivals: Arc<Mutex<Vec<Instant>>>,
        }

        impl Respond for LogResponder {
            fn respond(&self, request: &Request) -> ResponseTemplate {
                self.arrivals.lock().unwrap().push(Instant::now());
                let body = String::from_utf8_lossy(&request.body);
                if body.contains("svc-slow") {
                    ResponseTemplate::new(200)
                        .set_delay(Duration::from_millis(90))
                        .set_body_json(serde_json::json!({
                            "entries": [{
                                "timestamp": "2026-01-01T00:00:00Z",
                                "severity": "ERROR",
                                "textPayload": "slow-entry"
                            }]
                        }))
                } else {
                    ResponseTemplate::new(200)
                        .set_delay(Duration::from_millis(5))
                        .set_body_json(serde_json::json!({
                            "entries": [{
                                "timestamp": "2026-01-01T00:00:01Z",
                                "severity": "INFO",
                                "textPayload": "fast-entry"
                            }]
                        }))
                }
            }
        }

        let server = MockServer::start().await;
        let arrivals = Arc::new(Mutex::new(Vec::new()));
        Mock::given(method("POST"))
            .respond_with(LogResponder {
                arrivals: Arc::clone(&arrivals),
            })
            .mount(&server)
            .await;

        let client = GcpClient::new(Arc::new(TokenProvider::static_token("tok")), None)
            .await
            .unwrap()
            .with_retry_delays(vec![]);

        let mk = |name: &str| ObsTarget {
            service: ObsService::Run,
            project: "demo-proj".into(),
            location: "us-central1".into(),
            resource_type: "cloud_run_revision".into(),
            display: name.into(),
            labels: BTreeMap::from([("service_name".into(), name.into())]),
        };
        let targets = vec![mk("svc-slow"), mk("svc-fast")];

        let all = fetch_logs_for_targets(&client, &server.uri(), &targets, None, None, 10)
            .await
            .unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].0.display, "svc-slow");
        assert_eq!(all[0].1[0].message, "slow-entry");
        assert_eq!(all[1].0.display, "svc-fast");
        assert_eq!(all[1].1[0].message, "fast-entry");

        let times = arrivals.lock().unwrap();
        assert_eq!(times.len(), 2);
        assert!(
            times[1].duration_since(times[0]) < Duration::from_millis(85),
            "expected concurrent log fan-out, spread was {:?}",
            times[1].duration_since(times[0])
        );
    }
}
