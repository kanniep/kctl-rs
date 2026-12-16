//! kctl gcp run: Cloud Run Services & Jobs across org/folder/project scopes.
//!
//! Safe by default: every mutation renders a dry-run diff plan unless --apply.
//! nat-audit sums min-instance NAT port demand (Python kctl audit.py parity).

use std::time::Duration;

use clap::{Args, Subcommand};
use comfy_table::{Cell, Color, Table};
use owo_colors::OwoColorize;
use tokio::sync::mpsc;

use kctl_core::config::{active_profile, default_mode_map, load_config, resolve_quota_project};
use kctl_core::scope::ScopeArgs;
use kctl_gcp::lro::OperationEvent;
use kctl_gcp::{GcpClient, ScopeResolver, TokenProvider};
use kctl_resources::cloudrun::{self, NatSummary, RunMutation};
use kctl_resources::{
    ApplyOptions, BatchMutationReport, ChangeDisposition, CloudRunAdapter, PlannedChange,
    ResourceAdapter, RunFilter, RunKind,
};

#[derive(Subcommand)]
pub enum RunCommand {
    /// List Cloud Run Services & Jobs across scopes (read-only).
    List(RunScopeArgs),
    /// Set min/max instance counts (dry-run unless --apply).
    Scale(ScaleArgs),
    /// Set ingress traffic policy (dry-run unless --apply).
    SetIngress(SetIngressArgs),
    /// Set VPC egress policy (dry-run unless --apply).
    SetEgress(SetEgressArgs),
    /// Set/remove labels (dry-run unless --apply).
    SetLabels(SetLabelsArgs),
    /// NAT port capacity audit from min instances (read-only).
    NatAudit(NatAuditArgs),
}

#[derive(Args, Clone)]
pub struct RunScopeArgs {
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Service/job filter: name, project/name, project/location/name or full name.
    #[arg(long = "service", alias = "name", value_name = "NAME", value_delimiter = ',', num_args = 1..)]
    pub names: Vec<String>,
    /// Restrict to service or job.
    #[arg(long, value_name = "KIND")]
    pub kind: Option<String>,
    /// Filter by location/region.
    #[arg(long)]
    pub location: Option<String>,
    /// Free-text filter over name/uri/labels.
    #[arg(long)]
    pub text: Option<String>,
    /// Only services with min instances greater than N.
    #[arg(long, value_name = "N")]
    pub min_gt: Option<i64>,
    /// Cap the number of results.
    #[arg(long)]
    pub limit: Option<usize>,
    /// Machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Clone)]
pub struct RunExecArgs {
    /// Execute the mutation (default: dry-run diff only).
    #[arg(long)]
    pub apply: bool,
    /// Submit without waiting for LRO completion.
    #[arg(long)]
    pub no_wait: bool,
    /// Max concurrent mutations.
    #[arg(long, default_value_t = 4)]
    pub concurrency: usize,
    /// LRO poll interval seconds.
    #[arg(long, default_value_t = 5.0)]
    pub poll_interval: f64,
    /// LRO timeout seconds.
    #[arg(long, default_value_t = 1800.0)]
    pub timeout: f64,
}

#[derive(Args, Clone)]
pub struct ScaleArgs {
    #[command(flatten)]
    pub scope: RunScopeArgs,
    #[command(flatten)]
    pub exec: RunExecArgs,
    /// Target min instance count.
    #[arg(long)]
    pub min: Option<i64>,
    /// Target max instance count.
    #[arg(long)]
    pub max: Option<i64>,
}

#[derive(Args, Clone)]
pub struct SetIngressArgs {
    #[command(flatten)]
    pub scope: RunScopeArgs,
    #[command(flatten)]
    pub exec: RunExecArgs,
    /// all | internal | internal-lb (or full INGRESS_TRAFFIC_* enum).
    #[arg(long)]
    pub ingress: String,
}

#[derive(Args, Clone)]
pub struct SetEgressArgs {
    #[command(flatten)]
    pub scope: RunScopeArgs,
    #[command(flatten)]
    pub exec: RunExecArgs,
    /// all | private (or ALL_TRAFFIC / PRIVATE_RANGES_ONLY).
    #[arg(long)]
    pub egress: String,
}

#[derive(Args, Clone)]
pub struct SetLabelsArgs {
    #[command(flatten)]
    pub scope: RunScopeArgs,
    #[command(flatten)]
    pub exec: RunExecArgs,
    /// Labels to set: k=v,k2=v2.
    #[arg(long, value_name = "K=V")]
    pub labels: Option<String>,
    /// Label keys to remove.
    #[arg(long, value_delimiter = ',', num_args = 1..)]
    pub remove: Vec<String>,
}

#[derive(Args, Clone)]
pub struct NatAuditArgs {
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

fn parse_kind(raw: &str) -> anyhow::Result<RunKind> {
    match raw.trim().to_lowercase().as_str() {
        "service" | "services" => Ok(RunKind::Service),
        "job" | "jobs" => Ok(RunKind::Job),
        other => anyhow::bail!("invalid --kind {other:?} (service | job)"),
    }
}

pub async fn run(cmd: RunCommand, quota_flag: Option<&str>, readonly: bool) -> anyhow::Result<()> {
    let cfg = load_config().await?;
    let profile = active_profile(&cfg).await?;
    let quota = resolve_quota_project(quota_flag, &cfg, profile.as_ref());
    let mode_map = profile
        .as_ref()
        .map(|p| p.mode_map())
        .unwrap_or_else(default_mode_map);
    let tokens = std::sync::Arc::new(TokenProvider::new());
    let client = GcpClient::new(tokens, quota).await?;

    // NAT audit is a distinct read-only CAI path.
    if let RunCommand::NatAudit(args) = &cmd {
        // --env-mode lives on ScopeArgs; detach it so "all" never reaches spec
        // validation (which only knows alpha|beta|pro). Default pro = Python parity.
        let mut scope_args = args.scope.clone();
        let env = scope_args.env_mode.take().unwrap_or_else(|| "pro".into());
        let pro_only = match env.trim().to_lowercase().as_str() {
            "pro" => true,
            "all" => false,
            other => anyhow::bail!("invalid --env-mode {other:?} (pro | all)"),
        };
        let spec = scope_args.to_spec().await?;
        let tree = ScopeResolver::new(&client)
            .resolve(&spec, &mode_map)
            .await?;
        for w in &tree.warnings {
            eprintln!(
                "{}",
                format!("[warning] {}: {}", w.scope, w.message).yellow()
            );
        }
        let summary = cloudrun::nat_audit(
            &client,
            &cloudrun::RunEndpoints::default(),
            &tree,
            &mode_map,
            pro_only,
        )
        .await?;
        return render_nat(&summary, args.json);
    }

    let (scope_args, exec, mutation) = match &cmd {
        RunCommand::List(args) => (args, None, None),
        RunCommand::Scale(a) => (
            &a.scope,
            Some(&a.exec),
            Some(RunMutation::Scale {
                min: a.min,
                max: a.max,
            }),
        ),
        RunCommand::SetIngress(a) => (
            &a.scope,
            Some(&a.exec),
            Some(RunMutation::SetIngress {
                ingress: a.ingress.clone(),
            }),
        ),
        RunCommand::SetEgress(a) => (
            &a.scope,
            Some(&a.exec),
            Some(RunMutation::SetEgress {
                egress: a.egress.clone(),
            }),
        ),
        RunCommand::SetLabels(a) => {
            let set = match &a.labels {
                Some(raw) => cloudrun::parse_labels(raw).map_err(|e| anyhow::anyhow!(e))?,
                None => Default::default(),
            };
            (
                &a.scope,
                Some(&a.exec),
                Some(RunMutation::SetLabels {
                    set,
                    remove: a.remove.clone(),
                }),
            )
        }
        RunCommand::NatAudit(_) => unreachable!("handled above"),
    };

    let spec = scope_args.scope.to_spec().await?;
    let tree = ScopeResolver::new(&client)
        .resolve(&spec, &mode_map)
        .await?;
    let mut warnings: Vec<String> = tree
        .warnings
        .iter()
        .map(|w| format!("{}: {}", w.scope, w.message))
        .collect();

    let adapter = CloudRunAdapter::new();
    let filter = RunFilter {
        kind: scope_args.kind.as_deref().map(parse_kind).transpose()?,
        names: scope_args.names.clone(),
        location: scope_args.location.clone(),
        text: scope_args.text.clone(),
        only_min_gt: scope_args.min_gt,
        limit: scope_args.limit,
    };
    let batch = adapter.discover(&client, &tree, &filter, None).await?;
    warnings.extend(batch.warnings.clone());
    for w in &warnings {
        eprintln!("{}", format!("[warning] {w}").yellow());
    }

    if mutation.is_some() && (readonly || cfg.defaults.readonly) {
        anyhow::bail!(
            "read-only mode: mutation commands are disabled (--readonly / defaults.readonly)"
        );
    }
    match mutation {
        None => render_list(&batch, scope_args.json),
        Some(mutation) => {
            let plan = adapter.plan_mutation(&batch.items, &mutation)?;
            let exec = exec.expect("mutation commands carry exec args");
            if !exec.apply {
                render_plan(&plan, &warnings, scope_args.json)?;
                return Ok(());
            }
            let opts = ApplyOptions {
                concurrency: exec.concurrency,
                wait: !exec.no_wait,
                poll_interval: Duration::from_secs_f64(exec.poll_interval.max(0.01)),
                timeout: Duration::from_secs_f64(exec.timeout.max(1.0)),
            };
            let (tx, mut rx) = mpsc::channel::<OperationEvent>(64);
            let printer = tokio::spawn(async move {
                while let Some(ev) = rx.recv().await {
                    match ev {
                        OperationEvent::Started { op_key, .. } => {
                            eprintln!("[run] {op_key}: starting…");
                        }
                        OperationEvent::Polled {
                            op_key,
                            phase,
                            elapsed_ms,
                        } => {
                            eprintln!(
                                "[run] {op_key}: {phase} ({:.1}s)",
                                elapsed_ms as f64 / 1000.0
                            );
                        }
                        OperationEvent::Completed {
                            op_key,
                            outcome,
                            elapsed_ms,
                        } => {
                            eprintln!(
                                "[run] {op_key}: {outcome} ({:.1}s)",
                                elapsed_ms as f64 / 1000.0
                            );
                        }
                        OperationEvent::Failed { op_key, error, .. } => {
                            eprintln!("[run] {op_key}: ERROR — {error}");
                        }
                    }
                }
            });
            let report = adapter
                .apply_mutation(&client, &batch.items, &mutation, opts, tx)
                .await?;
            let _ = printer.await;
            render_report(&report, scope_args.json)?;
            Ok(())
        }
    }
}

fn render_list(
    batch: &kctl_resources::DiscoveryBatch<kctl_resources::RunResource>,
    json: bool,
) -> anyhow::Result<()> {
    let services = batch
        .items
        .iter()
        .filter(|r| r.kind == RunKind::Service)
        .count();
    let jobs = batch.items.len() - services;
    let min_gt0 = batch
        .items
        .iter()
        .filter(|r| r.min_instances.unwrap_or(0) > 0)
        .count();
    let counts = serde_json::json!({
        "total": batch.items.len(), "services": services, "jobs": jobs, "min_gt0": min_gt0,
    });
    if json {
        let out = serde_json::json!({
            "service": "run",
            "projects": batch.projects,
            "counts": counts,
            "warnings": batch.warnings,
            "items": batch.items,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    let mut table = Table::new();
    table.set_header([
        "Project", "Location", "Kind", "Name", "Min", "Max", "Ingress", "Status",
    ]);
    for r in &batch.items {
        let status = r.status_display();
        let color = if status == "RECONCILING" {
            Color::Yellow
        } else {
            Color::Green
        };
        table.add_row([
            Cell::new(&r.project),
            Cell::new(&r.location),
            Cell::new(r.kind.label()),
            Cell::new(&r.name),
            Cell::new(r.min_display()),
            Cell::new(r.max_display()),
            Cell::new(r.ingress.as_deref().unwrap_or("-")),
            Cell::new(status).fg(color),
        ]);
    }
    println!("{table}");
    println!(
        "run: {} total | {} services | {} jobs | {} with min > 0",
        counts["total"], counts["services"], counts["jobs"], counts["min_gt0"]
    );
    Ok(())
}

fn disposition_label(d: &ChangeDisposition) -> String {
    match d {
        ChangeDisposition::WillChange => "WILL CHANGE".into(),
        ChangeDisposition::Unchanged => "UNCHANGED".into(),
        ChangeDisposition::NotApplicable { reason } => format!("SKIP ({reason})"),
    }
}

fn render_plan(plan: &[PlannedChange], warnings: &[String], json: bool) -> anyhow::Result<()> {
    let will_change = plan
        .iter()
        .filter(|p| matches!(p.disposition, ChangeDisposition::WillChange))
        .count();
    let unchanged = plan
        .iter()
        .filter(|p| matches!(p.disposition, ChangeDisposition::Unchanged))
        .count();
    let skipped = plan.len() - will_change - unchanged;
    if json {
        let out = serde_json::json!({
            "service": "run",
            "dry_run": true,
            "counts": {"total": plan.len(), "will_change": will_change, "unchanged": unchanged, "skipped": skipped},
            "warnings": warnings,
            "plan": plan,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    let mut table = Table::new();
    table.set_header(["Disposition", "Resource", "Field", "Before", "After"]);
    for p in plan {
        if p.fields.is_empty() {
            table.add_row([
                Cell::new(disposition_label(&p.disposition)),
                Cell::new(p.resource_id.display_key()),
                Cell::new("-"),
                Cell::new("-"),
                Cell::new("-"),
            ]);
        }
        for f in &p.fields {
            table.add_row([
                Cell::new(disposition_label(&p.disposition)),
                Cell::new(p.resource_id.display_key()),
                Cell::new(&f.field),
                Cell::new(&f.before),
                Cell::new(&f.after).fg(Color::Green),
            ]);
        }
    }
    println!("{table}");
    println!(
        "run DRY-RUN: {} will change | {} unchanged | {} skipped — re-run with --apply to execute",
        will_change, unchanged, skipped
    );
    Ok(())
}

fn render_report(report: &BatchMutationReport, json: bool) -> anyhow::Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(report)?);
        return Ok(());
    }
    let mut table = Table::new();
    table.set_header(["Resource", "Status", "Detail", "Duration"]);
    for r in &report.results {
        let key = format!(
            "{}/{}",
            r["project"].as_str().unwrap_or("-"),
            r["name"].as_str().unwrap_or("-")
        );
        let status = r["status"].as_str().unwrap_or("-");
        let detail = if let Some(err) = r["error"].as_str() {
            err.to_string()
        } else if r.get("target_min").is_some() || r.get("target_max").is_some() {
            format!(
                "min {} max {}",
                r["target_min"]
                    .as_i64()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".into()),
                r["target_max"]
                    .as_i64()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".into())
            )
        } else {
            r["target_ingress"]
                .as_str()
                .or_else(|| r["target_egress"].as_str())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    r["labels_set"]
                        .as_object()
                        .map(|m| format!("{} labels set", m.len()))
                        .unwrap_or_else(|| "-".into())
                })
        };
        let color = if status == "ERROR" {
            Color::Red
        } else {
            Color::Green
        };
        let dur = r["duration_seconds"]
            .as_f64()
            .map(|d| format!("{d:.1}s"))
            .unwrap_or_else(|| "-".into());
        table.add_row([
            Cell::new(key),
            Cell::new(status).fg(color),
            Cell::new(detail),
            Cell::new(dur),
        ]);
    }
    println!("{table}");
    let counts: Vec<String> = report
        .counts
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect();
    println!("{} — {}", report.service, counts.join(" | "));
    if let Some(t) = &report.timing {
        if t.completed_count > 0 {
            println!(
                "timing: {} completed | wall {:.1}s | min {:.1}s avg {:.1}s max {:.1}s",
                t.completed_count,
                t.total_wall_seconds,
                t.min_seconds.unwrap_or(0.0),
                t.avg_seconds.unwrap_or(0.0),
                t.max_seconds.unwrap_or(0.0)
            );
        }
    }
    Ok(())
}

fn render_nat(s: &NatSummary, json: bool) -> anyhow::Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(s)?);
        return Ok(());
    }
    if s.items.is_empty() {
        println!(
            "No Cloud Run services found in {} (production projects).",
            s.scope
        );
        return Ok(());
    }
    let mut table = Table::new();
    table.set_header(["Project", "Type", "Name", "Instances"]);
    for i in &s.items {
        table.add_row([
            Cell::new(&i.project),
            Cell::new(&i.kind),
            Cell::new(&i.name),
            Cell::new(i.instances),
        ]);
    }
    println!("{table}");
    println!(
        "TOTAL INSTANCES (Service Min + Job Baseline): {}",
        s.total_instances
    );
    println!(
        "AS-IS  ({} ports/instance): {} ports, {}% of 1 NAT IP, {} instances remaining",
        s.as_is.ports_per_instance,
        s.as_is.total_ports,
        s.as_is.nat_ip_capacity_pct,
        s.as_is.remaining_instances_per_nat_ip
    );
    println!(
        "TO-BE  ({} ports/instance): {} ports, {}% of 1 NAT IP, {} instances remaining",
        s.to_be.ports_per_instance,
        s.to_be.total_ports,
        s.to_be.nat_ip_capacity_pct,
        s.to_be.remaining_instances_per_nat_ip
    );
    Ok(())
}
