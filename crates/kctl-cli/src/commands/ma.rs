//! kctl gcp sql|redis|alloydb: fleet maintenance across org/folder/project scopes.
//!
//! Safe by default: every mutation renders a dry-run diff plan unless --apply.
//! Python-kctl compat: ma check|set-window|apply|reschedule|deny-period subgroup
//! and memorystore alias for redis.

use std::time::Duration;

use clap::{Args, Subcommand};
use comfy_table::{Cell, Color, Table};
use owo_colors::OwoColorize;
use tokio::sync::mpsc;

use kctl_core::config::{active_profile, default_mode_map, load_config, resolve_quota_project};
use kctl_core::scope::ScopeArgs;
use kctl_gcp::lro::OperationEvent;
use kctl_gcp::{GcpClient, ScopeResolver, TokenProvider};
use kctl_resources::maintenance::{self, MaMutation};
use kctl_resources::{
    ApplyOptions, BatchMutationReport, ChangeDisposition, MaFilter, MaintenanceAdapter,
    PlannedChange, ResourceAdapter, ServiceKind,
};

#[derive(Subcommand)]
pub enum MaCommand {
    /// List maintenance state across scopes (read-only).
    #[command(alias = "check")]
    List(MaScopeArgs),
    /// Set maintenance window (dry-run unless --apply).
    SetWindow(SetWindowArgs),
    /// Apply latest maintenance version (dry-run unless --apply).
    #[command(alias = "apply")]
    ApplyMa(ApplyArgs),
    /// Reschedule scheduled maintenance — Cloud SQL & Redis (dry-run unless --apply).
    #[command(alias = "reschedule")]
    RescheduleMa(RescheduleArgs),
    /// Set or clear an AlloyDB deny maintenance period (dry-run unless --apply).
    DenyPeriod(DenyArgs),
    /// Python-kctl compat: ma check|set-window|apply|reschedule|deny-period.
    Ma {
        #[command(subcommand)]
        cmd: MaCompat,
    },
}

/// Non-recursive mirror of the verb tree for the legacy "ma" subgroup.
#[derive(Subcommand)]
pub enum MaCompat {
    /// List maintenance state (read-only).
    #[command(alias = "check")]
    List(MaScopeArgs),
    /// Set maintenance window (dry-run unless --apply).
    SetWindow(SetWindowArgs),
    /// Apply latest maintenance version (dry-run unless --apply).
    Apply(ApplyArgs),
    /// Reschedule scheduled maintenance (dry-run unless --apply).
    Reschedule(RescheduleArgs),
    /// Set or clear an AlloyDB deny maintenance period (dry-run unless --apply).
    DenyPeriod(DenyArgs),
}

impl From<MaCompat> for MaCommand {
    fn from(c: MaCompat) -> Self {
        match c {
            MaCompat::List(a) => Self::List(a),
            MaCompat::SetWindow(a) => Self::SetWindow(a),
            MaCompat::Apply(a) => Self::ApplyMa(a),
            MaCompat::Reschedule(a) => Self::RescheduleMa(a),
            MaCompat::DenyPeriod(a) => Self::DenyPeriod(a),
        }
    }
}

#[derive(Args, Clone)]
pub struct MaScopeArgs {
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Instance filter: name, project/name, project/location/name or full name.
    #[arg(long, value_name = "NAME", value_delimiter = ',', num_args = 1..)]
    pub instance: Vec<String>,
    /// Filter by region/location.
    #[arg(long)]
    pub region: Option<String>,
    /// Only resources with available maintenance updates.
    #[arg(long)]
    pub only_updates: bool,
    /// Only resources without a maintenance window.
    #[arg(long)]
    pub only_unset: bool,
    /// Machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Clone)]
pub struct MaExecArgs {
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
pub struct SetWindowArgs {
    #[command(flatten)]
    pub scope: MaScopeArgs,
    #[command(flatten)]
    pub exec: MaExecArgs,
    /// Day: MON..SUN, monday..sunday, or 1..7 (1=Monday).
    #[arg(long)]
    pub day: String,
    /// Hour 0..23 (UTC).
    #[arg(long)]
    pub hour: i64,
    /// Cloud SQL update track: canary | stable | week5.
    #[arg(long)]
    pub track: Option<String>,
}

#[derive(Args, Clone)]
pub struct ApplyArgs {
    #[command(flatten)]
    pub scope: MaScopeArgs,
    #[command(flatten)]
    pub exec: MaExecArgs,
}

#[derive(Args, Clone)]
pub struct RescheduleArgs {
    #[command(flatten)]
    pub scope: MaScopeArgs,
    #[command(flatten)]
    pub exec: MaExecArgs,
    /// immediate | next-window | specific-time.
    #[arg(long = "type", value_name = "TYPE")]
    pub kind: String,
    /// RFC3339 UTC timestamp (required for specific-time).
    #[arg(long)]
    pub time: Option<String>,
}

#[derive(Args, Clone)]
pub struct DenyArgs {
    #[command(flatten)]
    pub scope: MaScopeArgs,
    #[command(flatten)]
    pub exec: MaExecArgs,
    /// Start date YYYY-MM-DD.
    #[arg(long)]
    pub start: Option<String>,
    /// End date YYYY-MM-DD (on/after start).
    #[arg(long)]
    pub end: Option<String>,
    /// Period start time HH:MM (UTC).
    #[arg(long, default_value = "00:00")]
    pub time: String,
    /// Clear all deny periods.
    #[arg(long)]
    pub clear: bool,
}

/// Dispatch one service's maintenance command tree.
pub async fn run(
    service: ServiceKind,
    cmd: MaCommand,
    quota_flag: Option<&str>,
    readonly: bool,
) -> anyhow::Result<()> {
    let cmd = match cmd {
        MaCommand::Ma { cmd } => cmd.into(),
        other => other,
    };
    let (scope_args, exec, mutation) = match &cmd {
        MaCommand::List(args) => (args, None, None),
        MaCommand::SetWindow(a) => (
            &a.scope,
            Some(&a.exec),
            Some(
                maintenance::set_window_mutation(service, &a.day, a.hour, a.track.as_deref())
                    .map_err(|e| anyhow::anyhow!(e))?,
            ),
        ),
        MaCommand::ApplyMa(a) => (&a.scope, Some(&a.exec), Some(MaMutation::ApplyLatest)),
        MaCommand::RescheduleMa(a) => (
            &a.scope,
            Some(&a.exec),
            Some(
                maintenance::reschedule_mutation(&a.kind, a.time.as_deref())
                    .map_err(|e| anyhow::anyhow!(e))?,
            ),
        ),
        MaCommand::DenyPeriod(a) => (
            &a.scope,
            Some(&a.exec),
            Some(
                maintenance::deny_period_mutation(
                    a.start.as_deref(),
                    a.end.as_deref(),
                    &a.time,
                    a.clear,
                )
                .map_err(|e| anyhow::anyhow!(e))?,
            ),
        ),
        MaCommand::Ma { .. } => unreachable!("ma compat converted above"),
    };

    let spec = scope_args.scope.to_spec().await?;
    let cfg = load_config().await?;
    let profile = active_profile(&cfg).await?;
    let quota = resolve_quota_project(quota_flag, &cfg, profile.as_ref());
    let mode_map = profile
        .as_ref()
        .map(|p| p.mode_map())
        .unwrap_or_else(default_mode_map);
    let tokens = std::sync::Arc::new(TokenProvider::new());
    let client = GcpClient::new(tokens, quota).await?;
    let tree = ScopeResolver::new(&client)
        .resolve(&spec, &mode_map)
        .await?;
    let mut warnings: Vec<String> = tree
        .warnings
        .iter()
        .map(|w| format!("{}: {}", w.scope, w.message))
        .collect();

    let adapter = MaintenanceAdapter::new(service);
    let filter = MaFilter {
        instances: scope_args.instance.clone(),
        region: scope_args.region.clone(),
        only_updates: scope_args.only_updates,
        only_unset: scope_args.only_unset,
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
        None => render_list(service, &batch, scope_args.json),
        Some(mutation) => {
            let plan = adapter.plan_mutation(&batch.items, &mutation)?;
            let exec = exec.expect("mutation commands carry exec args");
            if !exec.apply {
                render_plan(service, &plan, &warnings, scope_args.json)?;
                return Ok(());
            }
            let opts = ApplyOptions {
                concurrency: exec.concurrency,
                wait: !exec.no_wait,
                poll_interval: Duration::from_secs_f64(exec.poll_interval.max(0.01)),
                timeout: Duration::from_secs_f64(exec.timeout.max(1.0)),
            };
            let (tx, mut rx) = mpsc::channel::<OperationEvent>(64);
            let label = service.label();
            let printer = tokio::spawn(async move {
                while let Some(ev) = rx.recv().await {
                    match ev {
                        OperationEvent::Started { op_key, .. } => {
                            eprintln!("[{label}] {op_key}: starting…");
                        }
                        OperationEvent::Polled {
                            op_key,
                            phase,
                            elapsed_ms,
                        } => {
                            eprintln!(
                                "[{label}] {op_key}: {phase} ({:.1}s)",
                                elapsed_ms as f64 / 1000.0
                            );
                        }
                        OperationEvent::Completed {
                            op_key,
                            outcome,
                            elapsed_ms,
                        } => {
                            eprintln!(
                                "[{label}] {op_key}: {outcome} ({:.1}s)",
                                elapsed_ms as f64 / 1000.0
                            );
                        }
                        OperationEvent::Failed { op_key, error, .. } => {
                            eprintln!("[{label}] {op_key}: ERROR — {error}");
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
    service: ServiceKind,
    batch: &kctl_resources::DiscoveryBatch<kctl_resources::MaResource>,
    json: bool,
) -> anyhow::Result<()> {
    let counts = serde_json::json!({
        "total": batch.items.len(),
        "window_set": batch.items.iter().filter(|r| r.has_window()).count(),
        "window_unset": batch.items.iter().filter(|r| !r.has_window()).count(),
        "update_available": batch.items.iter().filter(|r| !r.available_versions.is_empty()).count(),
        "scheduled": batch.items.iter().filter(|r| r.scheduled_start.is_some()).count(),
    });
    if json {
        let out = serde_json::json!({
            "service": service.label(),
            "projects": batch.projects,
            "counts": counts,
            "warnings": batch.warnings,
            "items": batch.items,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    let mut table = Table::new();
    table.set_header(["Project", "Location", "Name", "Version", "Window", "Status"]);
    for r in &batch.items {
        let status_color = match r.status.as_str() {
            "UPDATE_AVAILABLE" => Color::Yellow,
            "NO_WINDOW" => Color::Red,
            "SCHEDULED" => Color::Cyan,
            _ => Color::Green,
        };
        table.add_row([
            Cell::new(&r.project),
            Cell::new(&r.location),
            Cell::new(&r.name),
            Cell::new(r.current_version.as_deref().unwrap_or("-")),
            Cell::new(r.window_display()),
            Cell::new(&r.status).fg(status_color),
        ]);
    }
    println!("{table}");
    println!(
        "{}: {} total | {} window set | {} unset | {} updates available | {} scheduled",
        service.label(),
        counts["total"],
        counts["window_set"],
        counts["window_unset"],
        counts["update_available"],
        counts["scheduled"]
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

fn render_plan(
    service: ServiceKind,
    plan: &[PlannedChange],
    warnings: &[String],
    json: bool,
) -> anyhow::Result<()> {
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
            "service": service.label(),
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
        "{} DRY-RUN: {} will change | {} unchanged | {} skipped — re-run with --apply to execute",
        service.label(),
        will_change,
        unchanged,
        skipped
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
        let detail = r["error"]
            .as_str()
            .or_else(|| r["target_window"].as_str())
            .or_else(|| r["to_version"].as_str())
            .or_else(|| r["target_period"].as_str())
            .or_else(|| r["reschedule_type"].as_str())
            .unwrap_or("-");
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
