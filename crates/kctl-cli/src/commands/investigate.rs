//! kctl gcp investigate|errors|alerts|traces|trace: root-cause investigation.
//!
//! Read-only correlation of open alerts, top error groups (Error Reporting or
//! ERROR-log fallback), and slow traces; trace waterfall + trace->logs pivot.

use clap::Args;
use comfy_table::{Cell, Color, Table};
use futures::stream::{self, StreamExt};
use owo_colors::OwoColorize;

use kctl_core::scope::ScopeArgs;
use kctl_gcp::logging::{list_entries, logging_api_base};
use kctl_gcp::monitoring::list_alerts;
use kctl_gcp::trace::{get_trace, list_traces, trace_api_base};
use kctl_resources::investigate::{InvestigateBases, Investigation, TriageGroup, investigate};
use kctl_resources::observability::Range;

use super::obs::{discover_targets, parse_service, setup};

/// Bounded concurrent fan-out for investigation, alert, and trace queries.
const INVESTIGATE_CONCURRENCY: usize = 8;

#[derive(Args, Clone)]
pub struct InvestigateArgs {
    /// Service: run | sql | redis | alloydb.
    pub service: String,
    #[command(flatten)]
    pub scope: ScopeArgs,
    #[arg(long, value_name = "NAME")]
    pub resource: Option<String>,
    #[arg(long, default_value = "1h")]
    pub range: String,
    /// Only traces at least this slow (milliseconds).
    #[arg(long, value_name = "MS")]
    pub min_latency: Option<u64>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Clone)]
pub struct ErrorsArgs {
    pub service: String,
    #[command(flatten)]
    pub scope: ScopeArgs,
    #[arg(long, value_name = "NAME")]
    pub resource: Option<String>,
    #[arg(long, default_value = "1h")]
    pub range: String,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Clone)]
pub struct AlertsArgs {
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Alert state filter: OPEN (default) | CLOSED.
    #[arg(long, default_value = "OPEN")]
    pub state: String,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Clone)]
pub struct TracesArgs {
    pub service: String,
    #[command(flatten)]
    pub scope: ScopeArgs,
    #[arg(long, value_name = "NAME")]
    pub resource: Option<String>,
    #[arg(long, default_value = "1h")]
    pub range: String,
    #[arg(long, value_name = "MS")]
    pub min_latency: Option<u64>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Clone)]
pub struct TraceArgs {
    /// Project id containing the trace.
    pub project: String,
    /// Trace id (32-hex).
    pub trace_id: String,
    /// Also fetch logs correlated by trace id (across services).
    #[arg(long)]
    pub logs: bool,
    #[arg(long)]
    pub json: bool,
}

fn trend_spark(trend: &[i64]) -> String {
    const B: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    if trend.is_empty() {
        return "-".into();
    }
    let max = *trend.iter().max().unwrap_or(&1).max(&1);
    trend
        .iter()
        .map(|v| B[(((*v as f64 / max as f64) * 7.0).round() as usize).min(7)])
        .collect()
}

fn service_name_of(t: &kctl_resources::observability::ObsTarget) -> Option<String> {
    t.labels.get("service_name").cloned()
}

fn render_error_groups(groups: &[TriageGroup]) {
    let mut table = Table::new();
    table.set_header(["#", "Count", "Trend", "Services", "Source", "Error"]);
    for (i, g) in groups.iter().enumerate() {
        let src = match g.source {
            kctl_resources::investigate::GroupSource::ErrorReporting => "ER",
            kctl_resources::investigate::GroupSource::Logs => "logs",
        };
        let name: String = g.name.chars().take(70).collect();
        table.add_row([
            Cell::new(i + 1),
            Cell::new(g.count).fg(Color::Red),
            Cell::new(trend_spark(&g.trend)),
            Cell::new(g.services.join(",")),
            Cell::new(src),
            Cell::new(name),
        ]);
    }
    println!("{table}");
}

fn render_investigation(inv: &Investigation, json: bool) -> anyhow::Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(inv)?);
        return Ok(());
    }
    println!("{} — window {}", inv.target_display, inv.window_label);
    println!(
        "{} open alerts | {} error groups ({}) | {} traces{}",
        inv.alerts.len(),
        inv.error_groups.len(),
        if inv.error_reporting_available {
            "Error Reporting"
        } else {
            "log fallback"
        },
        inv.traces.len(),
        if inv.tracing_available {
            ""
        } else {
            " (tracing not enabled)"
        }
    );
    if !inv.alerts.is_empty() {
        let mut t = Table::new();
        t.set_header(["State", "Policy", "Condition", "Start"]);
        for a in &inv.alerts {
            t.add_row([
                Cell::new(&a.state).fg(Color::Red),
                Cell::new(&a.policy_name),
                Cell::new(&a.condition_name),
                Cell::new(&a.start_time),
            ]);
        }
        println!("{t}");
    }
    if !inv.error_groups.is_empty() {
        render_error_groups(&inv.error_groups);
    }
    if !inv.traces.is_empty() {
        let mut t = Table::new();
        t.set_header(["Latency(ms)", "Root span", "Trace id"]);
        for tr in &inv.traces {
            t.add_row([
                Cell::new(format!("{:.0}", tr.latency_ms)).fg(Color::Yellow),
                Cell::new(&tr.root_name),
                Cell::new(&tr.trace_id),
            ]);
        }
        println!("{t}");
    }
    Ok(())
}

async fn investigate_targets(
    client: &kctl_gcp::GcpClient,
    bases: &InvestigateBases,
    targets: &[kctl_resources::observability::ObsTarget],
    range: Range,
    now: jiff::Timestamp,
    min_latency: Option<u64>,
) -> anyhow::Result<Vec<Investigation>> {
    let mut results: Vec<(usize, Result<Investigation, kctl_gcp::GcpApiError>)> =
        stream::iter(targets.iter().enumerate())
            .map(|(idx, t)| async move {
                let svc = service_name_of(t);
                let res =
                    investigate(client, bases, t, range, now, svc.as_deref(), min_latency).await;
                (idx, res)
            })
            .buffer_unordered(INVESTIGATE_CONCURRENCY)
            .collect()
            .await;
    results.sort_by_key(|(idx, _)| *idx);
    let mut ordered = Vec::with_capacity(results.len());
    for (_, res) in results {
        ordered.push(res?);
    }
    Ok(ordered)
}

async fn fetch_alerts_for_projects(
    client: &kctl_gcp::GcpClient,
    base: &str,
    projects: &[kctl_core::scope::ProjectNode],
    state: &str,
) -> Vec<kctl_gcp::monitoring::Alert> {
    let mut per_project: Vec<(usize, Vec<kctl_gcp::monitoring::Alert>)> =
        stream::iter(projects.iter().enumerate())
            .map(|(idx, p)| async move {
                let alerts = list_alerts(client, base, &p.project_id, Some(state), 100)
                    .await
                    .unwrap_or_default();
                (idx, alerts)
            })
            .buffer_unordered(INVESTIGATE_CONCURRENCY)
            .collect()
            .await;
    per_project.sort_by_key(|(idx, _)| *idx);
    per_project.into_iter().flat_map(|(_, a)| a).collect()
}

async fn fetch_traces_for_targets(
    client: &kctl_gcp::GcpClient,
    base: &str,
    targets: &[kctl_resources::observability::ObsTarget],
    filter: &str,
    start: &str,
    end: &str,
) -> Vec<kctl_gcp::trace::TraceSummary> {
    let mut per_target: Vec<(usize, Vec<kctl_gcp::trace::TraceSummary>)> =
        stream::iter(targets.iter().enumerate())
            .map(|(idx, t)| async move {
                let traces = list_traces(client, base, &t.project, filter, start, end, 50)
                    .await
                    .unwrap_or_default();
                (idx, traces)
            })
            .buffer_unordered(INVESTIGATE_CONCURRENCY)
            .collect()
            .await;
    per_target.sort_by_key(|(idx, _)| *idx);
    per_target.into_iter().flat_map(|(_, tr)| tr).collect()
}

pub async fn run_investigate(args: InvestigateArgs, quota: Option<&str>) -> anyhow::Result<()> {
    let service = parse_service(&args.service)?;
    let range = Range::parse(&args.range).map_err(|e| anyhow::anyhow!(e))?;
    let (client, tree) = setup(&args.scope, quota).await?;
    let targets = discover_targets(service, &client, &tree, args.resource.as_deref()).await?;
    if targets.is_empty() {
        anyhow::bail!("no {} resources found in scope", args.service);
    }
    let bases = InvestigateBases::default();
    let now = jiff::Timestamp::now();
    let investigations =
        investigate_targets(&client, &bases, &targets, range, now, args.min_latency).await?;
    for inv in &investigations {
        render_investigation(inv, args.json)?;
    }
    Ok(())
}

pub async fn run_errors(args: ErrorsArgs, quota: Option<&str>) -> anyhow::Result<()> {
    let service = parse_service(&args.service)?;
    let range = Range::parse(&args.range).map_err(|e| anyhow::anyhow!(e))?;
    let (client, tree) = setup(&args.scope, quota).await?;
    let targets = discover_targets(service, &client, &tree, args.resource.as_deref()).await?;
    if targets.is_empty() {
        anyhow::bail!("no {} resources found in scope", args.service);
    }
    let bases = InvestigateBases::default();
    let now = jiff::Timestamp::now();
    let investigations = investigate_targets(&client, &bases, &targets, range, now, None).await?;
    for (t, inv) in targets.iter().zip(&investigations) {
        if args.json {
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &serde_json::json!({"target": t.display, "error_reporting_available": inv.error_reporting_available, "error_groups": inv.error_groups})
                )?
            );
        } else {
            println!(
                "{} — {} error groups ({})",
                t.display,
                inv.error_groups.len(),
                if inv.error_reporting_available {
                    "Error Reporting"
                } else {
                    "log fallback"
                }
            );
            render_error_groups(&inv.error_groups);
        }
    }
    Ok(())
}

pub async fn run_alerts(args: AlertsArgs, quota: Option<&str>) -> anyhow::Result<()> {
    let (client, tree) = setup(&args.scope, quota).await?;
    let base = kctl_gcp::monitoring::monitoring_api_base();
    let all = fetch_alerts_for_projects(&client, &base, &tree.projects, &args.state).await;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({"state": args.state, "alerts": all}))?
        );
        return Ok(());
    }
    let mut t = Table::new();
    t.set_header(["State", "Policy", "Condition", "Resource", "Start"]);
    for a in &all {
        t.add_row([
            Cell::new(&a.state).fg(Color::Red),
            Cell::new(&a.policy_name),
            Cell::new(&a.condition_name),
            Cell::new(&a.resource_type),
            Cell::new(&a.start_time),
        ]);
    }
    println!("{t}");
    println!("{} {} alerts", all.len(), args.state);
    Ok(())
}

pub async fn run_traces(args: TracesArgs, quota: Option<&str>) -> anyhow::Result<()> {
    let service = parse_service(&args.service)?;
    let range = Range::parse(&args.range).map_err(|e| anyhow::anyhow!(e))?;
    let (client, tree) = setup(&args.scope, quota).await?;
    let targets = discover_targets(service, &client, &tree, args.resource.as_deref()).await?;
    if targets.is_empty() {
        anyhow::bail!("no {} resources found in scope", args.service);
    }
    let base = trace_api_base();
    let now = jiff::Timestamp::now();
    let start = jiff::Timestamp::from_second(now.as_second() - range.seconds())
        .map_err(|e| anyhow::anyhow!(e))?;
    let filter = args
        .min_latency
        .map(|ms| format!("latency:{}ms", ms))
        .unwrap_or_default();
    let start_s = start.to_string();
    let now_s = now.to_string();
    let all = fetch_traces_for_targets(&client, &base, &targets, &filter, &start_s, &now_s).await;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({"traces": all}))?
        );
        return Ok(());
    }
    let mut t = Table::new();
    t.set_header(["Latency(ms)", "Root span", "Spans", "Trace id"]);
    for tr in &all {
        t.add_row([
            Cell::new(format!("{:.0}", tr.latency_ms)).fg(Color::Yellow),
            Cell::new(&tr.root_name),
            Cell::new(tr.span_count),
            Cell::new(&tr.trace_id),
        ]);
    }
    println!("{t}");
    println!("{} traces (range {})", all.len(), range.label());
    Ok(())
}

pub async fn run_trace(args: TraceArgs, quota: Option<&str>) -> anyhow::Result<()> {
    let cfg = kctl_core::config::load_config().await?;
    let profile = kctl_core::config::active_profile(&cfg).await?;
    let quota_p = kctl_core::config::resolve_quota_project(quota, &cfg, profile.as_ref());
    let client =
        kctl_gcp::GcpClient::new(std::sync::Arc::new(kctl_gcp::TokenProvider::new()), quota_p)
            .await?;
    let trace_base = trace_api_base();
    let (detail, logs) = if args.logs {
        let filter = format!(
            "trace=\"projects/{}/traces/{}\"",
            args.project, args.trace_id
        );
        let log_base = logging_api_base();
        let (detail_res, logs_res) = tokio::join!(
            get_trace(&client, &trace_base, &args.project, &args.trace_id),
            list_entries(
                &client,
                &log_base,
                &args.project,
                &filter,
                "timestamp asc",
                200,
            ),
        );
        (detail_res?, logs_res.unwrap_or_default())
    } else {
        (
            get_trace(&client, &trace_base, &args.project, &args.trace_id).await?,
            vec![],
        )
    };
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(
                &serde_json::json!({"trace": detail, "correlated_logs": logs})
            )?
        );
        return Ok(());
    }
    // Waterfall: indent by parent depth, duration + status per span.
    let depth = |span: &kctl_gcp::trace::TraceSpan| -> usize {
        let mut d = 0;
        let mut pid = span.parent_span_id.clone();
        while !pid.is_empty() {
            d += 1;
            match detail.spans.iter().find(|s| s.span_id == pid) {
                Some(p) => pid = p.parent_span_id.clone(),
                None => break,
            }
            if d > 32 {
                break;
            }
        }
        d
    };
    println!("trace {} ({} spans)", args.trace_id, detail.spans.len());
    for s in &detail.spans {
        let dur = (s.end - s.start) * 1000.0;
        let status = s.status_code.as_deref().unwrap_or("");
        let bad = status.starts_with('5') || status.starts_with('4');
        let line = format!(
            "{}{}  {:.0}ms {}",
            "  ".repeat(depth(s)),
            s.name,
            dur,
            status
        );
        if bad {
            println!("{}", line.red());
        } else {
            println!("{line}");
        }
    }
    if args.logs {
        println!("\n{} correlated log entries (trace id):", logs.len());
        for e in &logs {
            println!(
                "{} {:9} {}",
                e.timestamp,
                e.severity,
                e.message.chars().take(120).collect::<String>()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    #[tokio::test]
    async fn fetch_alerts_fans_out_across_projects_deterministically_with_partial_error() {
        struct AlertResponder {
            arrivals: Arc<Mutex<Vec<Instant>>>,
        }

        impl Respond for AlertResponder {
            fn respond(&self, request: &Request) -> ResponseTemplate {
                self.arrivals.lock().unwrap().push(Instant::now());
                let p = request.url.path();
                if p.contains("/proj-slow/") {
                    ResponseTemplate::new(200)
                        .set_delay(Duration::from_millis(90))
                        .set_body_json(serde_json::json!({
                            "alerts": [{
                                "name": "projects/proj-slow/alerts/a-1",
                                "state": "OPEN",
                                "policyName": "SlowPolicy",
                                "startTime": "2026-01-01T00:00:00Z"
                            }]
                        }))
                } else if p.contains("/proj-denied/") {
                    ResponseTemplate::new(403).set_body_json(serde_json::json!({
                        "error": { "code": 403, "message": "denied", "status": "PERMISSION_DENIED" }
                    }))
                } else {
                    ResponseTemplate::new(200)
                        .set_delay(Duration::from_millis(5))
                        .set_body_json(serde_json::json!({
                            "alerts": [{
                                "name": "projects/proj-fast/alerts/a-2",
                                "state": "OPEN",
                                "policyName": "FastPolicy",
                                "startTime": "2026-01-01T00:01:00Z"
                            }]
                        }))
                }
            }
        }

        let server = MockServer::start().await;
        let arrivals = Arc::new(Mutex::new(Vec::new()));
        Mock::given(method("GET"))
            .respond_with(AlertResponder {
                arrivals: Arc::clone(&arrivals),
            })
            .mount(&server)
            .await;

        let client =
            kctl_gcp::GcpClient::new(Arc::new(kctl_gcp::TokenProvider::static_token("tok")), None)
                .await
                .unwrap()
                .with_retry_delays(vec![]);

        let mk_proj = |id: &str| kctl_core::scope::ProjectNode {
            project_id: id.into(),
            project_number: String::new(),
            display_name: id.into(),
            parent: None,
            ancestry_path: vec![],
            ancestry_ids: vec![],
            labels: std::collections::BTreeMap::new(),
            inferred_mode: None,
        };
        let projects = vec![
            mk_proj("proj-slow"),
            mk_proj("proj-denied"),
            mk_proj("proj-fast"),
        ];

        let alerts = fetch_alerts_for_projects(&client, &server.uri(), &projects, "OPEN").await;
        let policies: Vec<&str> = alerts.iter().map(|a| a.policy_name.as_str()).collect();
        assert_eq!(policies, vec!["SlowPolicy", "FastPolicy"]);

        let times = arrivals.lock().unwrap();
        assert_eq!(times.len(), 3);
        assert!(
            times[2].duration_since(times[0]) < Duration::from_millis(85),
            "expected concurrent alert fan-out, spread was {:?}",
            times[2].duration_since(times[0])
        );
    }
}
