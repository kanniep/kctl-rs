//! `kctl gcp secrets`: multi-scope Secret Manager exploration, hygiene audit,
//! masked reveal, and safe dry-run mutations.
//!
//! SECURITY INVARIANTS:
//! - `list`, `inspect`, `versions`, and `audit` are strictly metadata-only and
//!   NEVER call `:access`.
//! - `access` without `--reveal` NEVER outputs plaintext (and by default only
//!   fetches version metadata via `get_version`, unless `--fingerprint-only` is
//!   requested to compute byte length + SHA-256 without displaying plaintext).
//! - `add-version` reads payload bytes asynchronously via `--file` (`tokio::fs::read`)
//!   or `--stdin` (`tokio::io::stdin`), never from CLI arguments. Dry-run diffs
//!   show ONLY SHA-256 digest and byte length — NEVER plaintext.
//! - Secret payload bytes are NEVER logged or traced.
//! - All mutations default to dry-run (0 writes), require `--apply` (alias `--yes`),
//!   respect `--readonly` / `defaults.readonly`, and never prompt on non-TTY.

use std::collections::BTreeMap;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Subcommand, ValueEnum};
use comfy_table::{Cell, Color, Table};
use owo_colors::OwoColorize;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;

use kctl_core::config::{
    Profile, active_profile, default_mode_map, load_config, resolve_quota_project,
};
use kctl_core::scope::{ScopeArgs, ScopeSpec, ScopeTree};
use kctl_gcp::secrets::{
    SecretPayload, SecretRecord, SecretVersionRecord, SecretVersionState, access_secret_version,
    get_secret, get_version, list_versions, secretmanager_api_base,
};
use kctl_gcp::{GcpClient, ScopeResolver, TokenProvider};
use kctl_resources::{
    ApplyOptions, BatchMutationReport, ChangeDisposition, DiscoveryEvent, PlannedChange,
    SecretAdapter, SecretAuditConfig, SecretFilter, SecretHygieneFinding, SecretHygieneSeverity,
    SecretInventoryItem, SecretMutation, audit_secret_hygiene,
};

const MASKED_PLACEHOLDER: &str = "[MASKED — pass --reveal to display]";

/// Secret Manager subcommands under `kctl gcp secrets`.
#[derive(Subcommand)]
pub enum SecretsCommand {
    /// List Secret Manager secrets across org/folder/project scopes (metadata-only).
    List(ListArgs),
    /// Inspect one secret's metadata, versions, and hygiene findings (metadata-only).
    Inspect(InspectArgs),
    /// List all versions of a secret with state, timestamps, and etag (metadata-only).
    Versions(VersionsArgs),
    /// Run a multi-scope Secret Manager hygiene audit (metadata-only).
    Audit(AuditArgs),
    /// Access a secret version (masked by default; pass --reveal to print plaintext).
    Access(AccessArgs),
    /// Add a new secret version from --file or --stdin (dry-run by default).
    AddVersion(AddVersionArgs),
    /// Disable a secret version (dry-run by default).
    Disable(VersionMutationArgs),
    /// Enable a disabled secret version (dry-run by default).
    Enable(VersionMutationArgs),
    /// Permanently destroy a secret version (dry-run by default; IRREVERSIBLE).
    Destroy(VersionMutationArgs),
    /// Update secret expiration, rotation period, or labels (dry-run by default).
    SetPolicy(SetPolicyArgs),
}

/// Shared execution flags for mutating subcommands.
#[derive(Args, Clone, Copy, Debug, Default)]
pub struct ApplyArgs {
    /// Execute writes (alias: --yes). Without this flag mutations stay dry-run.
    #[arg(long, visible_alias = "yes")]
    pub apply: bool,
    /// Emit machine-readable JSON on stdout (warnings go to stderr).
    #[arg(long)]
    pub json: bool,
}

/// Minimum severity threshold for `audit`.
#[derive(ValueEnum, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MinSeverityArg {
    #[default]
    Info,
    Low,
    Medium,
    High,
}

impl MinSeverityArg {
    fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
        }
    }
}

/// Optional version state filter for `versions`.
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionStateArg {
    Enabled,
    Disabled,
    Destroyed,
}

impl VersionStateArg {
    fn matches(self, state: SecretVersionState) -> bool {
        matches!(
            (self, state),
            (Self::Enabled, SecretVersionState::Enabled)
                | (Self::Disabled, SecretVersionState::Disabled)
                | (Self::Destroyed, SecretVersionState::Destroyed)
        )
    }
}

#[derive(Args, Clone, Debug)]
pub struct ListArgs {
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Case-insensitive substring filter on secret ID or full resource name.
    #[arg(long, value_name = "SUBSTR")]
    pub name: Option<String>,
    /// Required label filter in `k=v` form (repeatable).
    #[arg(long = "label", value_name = "K=V")]
    pub labels: Vec<String>,
    /// Fetch per-secret version metadata (enables version counts and version hygiene checks).
    #[arg(long)]
    pub with_versions: bool,
    /// Keep only secrets with at least one hygiene finding.
    #[arg(long)]
    pub only_with_findings: bool,
    /// Keep only CMEK-encrypted secrets.
    #[arg(long, conflicts_with = "google_managed")]
    pub cmek: bool,
    /// Keep only Google-managed encryption secrets.
    #[arg(long, conflicts_with = "cmek")]
    pub google_managed: bool,
    /// Machine-readable JSON output on stdout.
    #[arg(long, conflicts_with = "csv")]
    pub json: bool,
    /// RFC-4180 CSV output on stdout.
    #[arg(long, conflicts_with = "json")]
    pub csv: bool,
}

#[derive(Args, Clone, Debug)]
pub struct InspectArgs {
    /// Secret ID (or full `projects/<project>/secrets/<id>` resource name).
    #[arg(value_name = "SECRET")]
    pub secret: String,
    /// GCP project ID owning the secret.
    #[arg(short = 'p', long = "project", value_name = "PROJECT")]
    pub project: String,
    /// Max concurrently ENABLED versions before flagging version sprawl.
    #[arg(long, default_value_t = 3, value_name = "N")]
    pub max_enabled: usize,
    /// Warn when expireTime is within this many days.
    #[arg(long, default_value_t = 30, value_name = "DAYS")]
    pub expiry_warn_days: i64,
    /// Machine-readable JSON output on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Clone, Debug)]
pub struct VersionsArgs {
    /// Secret ID (or full `projects/<project>/secrets/<id>` resource name).
    #[arg(value_name = "SECRET")]
    pub secret: String,
    /// GCP project ID owning the secret.
    #[arg(short = 'p', long = "project", value_name = "PROJECT")]
    pub project: String,
    /// Filter versions by lifecycle state.
    #[arg(long, value_enum)]
    pub state: Option<VersionStateArg>,
    /// Machine-readable JSON output on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Clone, Debug)]
pub struct AuditArgs {
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Case-insensitive substring filter on secret ID or full resource name.
    #[arg(long, value_name = "SUBSTR")]
    pub name: Option<String>,
    /// Required label filter in `k=v` form (repeatable).
    #[arg(long = "label", value_name = "K=V")]
    pub labels: Vec<String>,
    /// Max concurrently ENABLED versions before flagging version sprawl.
    #[arg(long, default_value_t = 3, value_name = "N")]
    pub max_enabled: usize,
    /// Warn when expireTime is within this many days.
    #[arg(long, default_value_t = 30, value_name = "DAYS")]
    pub expiry_warn_days: i64,
    /// Minimum finding severity to include.
    #[arg(long, value_enum, default_value_t = MinSeverityArg::Info)]
    pub min_severity: MinSeverityArg,
    /// Machine-readable JSON output on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Clone, Debug)]
pub struct AccessArgs {
    /// Secret ID (or full `projects/<project>/secrets/<id>` resource name).
    #[arg(value_name = "SECRET")]
    pub secret: String,
    /// GCP project ID owning the secret.
    #[arg(short = 'p', long = "project", value_name = "PROJECT")]
    pub project: String,
    /// Secret version ID or `latest`.
    #[arg(long, default_value = "latest", value_name = "VERSION")]
    pub version: String,
    /// Explicitly access and display the secret plaintext payload.
    #[arg(long, conflicts_with = "fingerprint_only")]
    pub reveal: bool,
    /// Output exact decoded payload bytes with no decoration (requires --reveal).
    #[arg(long, conflicts_with_all = ["json", "fingerprint_only"])]
    pub raw: bool,
    /// Access payload only to compute byte length and SHA-256 without printing plaintext.
    #[arg(long, conflicts_with_all = ["reveal", "raw"])]
    pub fingerprint_only: bool,
    /// Machine-readable JSON output on stdout.
    #[arg(long, conflicts_with = "raw")]
    pub json: bool,
}

#[derive(Args, Clone, Debug)]
pub struct AddVersionArgs {
    /// Secret ID (or full `projects/<project>/secrets/<id>` resource name).
    #[arg(value_name = "SECRET")]
    pub secret: String,
    /// GCP project ID owning the secret.
    #[arg(short = 'p', long = "project", value_name = "PROJECT")]
    pub project: String,
    /// Read secret payload bytes asynchronously from a file.
    #[arg(
        long,
        value_name = "PATH",
        conflicts_with = "stdin",
        required_unless_present = "stdin"
    )]
    pub file: Option<PathBuf>,
    /// Read secret payload bytes asynchronously from standard input.
    #[arg(long, conflicts_with = "file", required_unless_present = "file")]
    pub stdin: bool,
    #[command(flatten)]
    pub apply: ApplyArgs,
}

#[derive(Args, Clone, Debug)]
pub struct VersionMutationArgs {
    /// Secret ID (or full `projects/<project>/secrets/<id>` resource name).
    #[arg(value_name = "SECRET")]
    pub secret: String,
    /// GCP project ID owning the secret.
    #[arg(short = 'p', long = "project", value_name = "PROJECT")]
    pub project: String,
    /// Target secret version ID (e.g. `1`, `2`).
    #[arg(long, value_name = "VERSION")]
    pub version: String,
    /// Optional optimistic concurrency ETag.
    #[arg(long, value_name = "ETAG")]
    pub etag: Option<String>,
    #[command(flatten)]
    pub apply: ApplyArgs,
}

#[derive(Args, Clone, Debug)]
pub struct SetPolicyArgs {
    /// Secret ID (or full `projects/<project>/secrets/<id>` resource name).
    #[arg(value_name = "SECRET")]
    pub secret: String,
    /// GCP project ID owning the secret.
    #[arg(short = 'p', long = "project", value_name = "PROJECT")]
    pub project: String,
    /// Set secret expiration timestamp (RFC 3339, e.g. `2027-01-01T00:00:00Z`).
    #[arg(long, value_name = "RFC3339", conflicts_with = "clear_expire_time")]
    pub expire_time: Option<String>,
    /// Clear the secret's expiration timestamp.
    #[arg(long, conflicts_with = "expire_time")]
    pub clear_expire_time: bool,
    /// Set secret rotation period duration (e.g. `2592000s`).
    #[arg(
        long,
        value_name = "DURATION",
        conflicts_with = "clear_rotation_period"
    )]
    pub rotation_period: Option<String>,
    /// Clear the secret's rotation period.
    #[arg(long, conflicts_with = "rotation_period")]
    pub clear_rotation_period: bool,
    /// Set or update a label in `k=v` form (repeatable).
    #[arg(long = "label", value_name = "K=V")]
    pub labels: Vec<String>,
    /// Remove a label key (repeatable).
    #[arg(long = "remove-label", value_name = "KEY")]
    pub remove_labels: Vec<String>,
    #[command(flatten)]
    pub apply: ApplyArgs,
}

fn is_apply(cmd: &SecretsCommand) -> bool {
    match cmd {
        SecretsCommand::AddVersion(a) => a.apply.apply,
        SecretsCommand::Disable(a) | SecretsCommand::Enable(a) | SecretsCommand::Destroy(a) => {
            a.apply.apply
        }
        SecretsCommand::SetPolicy(a) => a.apply.apply,
        SecretsCommand::List(_)
        | SecretsCommand::Inspect(_)
        | SecretsCommand::Versions(_)
        | SecretsCommand::Audit(_)
        | SecretsCommand::Access(_) => false,
    }
}

/// Dispatch `kctl gcp secrets <subcommand>`.
pub async fn run(cmd: SecretsCommand, quota_flag: Option<&str>, readonly: bool) -> Result<()> {
    if readonly && is_apply(&cmd) {
        bail!(
            "read-only mode: refusing --apply (mutation commands are disabled when --readonly is active)"
        );
    }

    // Validate local CLI invariants before building HTTP clients or touching the network.
    if let SecretsCommand::Access(args) = &cmd
        && args.raw
        && !args.reveal
    {
        bail!("--raw requires --reveal to output raw secret payload bytes");
    }

    let cfg = load_config().await?;
    if cfg.defaults.readonly && is_apply(&cmd) {
        bail!(
            "read-only mode: refusing --apply (mutation commands are disabled by defaults.readonly)"
        );
    }

    let profile = active_profile(&cfg).await?;
    let quota = resolve_quota_project(quota_flag, &cfg, profile.as_ref());
    let tokens = Arc::new(TokenProvider::new());
    let client = Arc::new(GcpClient::new(tokens, quota).await?);
    let base = secretmanager_api_base();
    let adapter = SecretAdapter::with_base(Arc::clone(&client), base.clone());

    match cmd {
        SecretsCommand::List(args) => run_list(&client, &adapter, profile.as_ref(), args).await,
        SecretsCommand::Inspect(args) => run_inspect(&client, &base, args).await,
        SecretsCommand::Versions(args) => run_versions(&client, &base, args).await,
        SecretsCommand::Audit(args) => run_audit(&client, &adapter, profile.as_ref(), args).await,
        SecretsCommand::Access(args) => run_access(&client, &base, args).await,
        SecretsCommand::AddVersion(args) => run_add_version(&adapter, args).await,
        SecretsCommand::Disable(args) => {
            let secret_id = normalize_secret_id(&args.secret)?;
            let version_id = normalize_version_id(&args.version)?;
            let op = SecretMutation::DisableVersion {
                project: args.project,
                secret_id,
                version_id,
                etag: args.etag,
            };
            run_mutation(&adapter, op, args.apply, false, true).await
        }
        SecretsCommand::Enable(args) => {
            let secret_id = normalize_secret_id(&args.secret)?;
            let version_id = normalize_version_id(&args.version)?;
            let op = SecretMutation::EnableVersion {
                project: args.project,
                secret_id,
                version_id,
                etag: args.etag,
            };
            run_mutation(&adapter, op, args.apply, false, true).await
        }
        SecretsCommand::Destroy(args) => {
            let secret_id = normalize_secret_id(&args.secret)?;
            let version_id = normalize_version_id(&args.version)?;
            let op = SecretMutation::DestroyVersion {
                project: args.project,
                secret_id,
                version_id,
                etag: args.etag,
            };
            run_mutation(&adapter, op, args.apply, true, true).await
        }
        SecretsCommand::SetPolicy(args) => run_set_policy(&adapter, args).await,
    }
}

async fn resolve_scope(
    client: &GcpClient,
    scope: &ScopeArgs,
    profile: Option<&Profile>,
) -> Result<(ScopeSpec, ScopeTree, Vec<String>)> {
    let has_explicit = scope.accessible
        || scope.org.is_some()
        || !scope.folder.is_empty()
        || !scope.project.is_empty()
        || scope.projects_file.is_some();

    let spec = if has_explicit {
        scope.to_spec().await?
    } else if let Some(org_id) = profile
        .and_then(|p| p.org_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        ScopeSpec::new(
            Some(org_id),
            &[],
            &[],
            None,
            scope.env_mode.as_deref(),
            !scope.no_recursive,
        )
        .await?
    } else {
        scope.to_spec().await?
    };

    let mode_map = profile
        .map(Profile::mode_map)
        .unwrap_or_else(default_mode_map);
    let tree = ScopeResolver::new(client).resolve(&spec, &mode_map).await?;
    let warnings = tree
        .warnings
        .iter()
        .map(|w| format!("{}: {}", w.scope, w.message))
        .collect();
    Ok((spec, tree, warnings))
}

fn spawn_event_printer(
    machine_output: bool,
) -> (mpsc::Sender<DiscoveryEvent>, tokio::task::JoinHandle<()>) {
    let (tx, mut rx) = mpsc::channel::<DiscoveryEvent>(256);
    let handle = tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            if let DiscoveryEvent::Warning { scope, message } = ev {
                eprintln!("{}", format!("[warning] {scope}: {message}").yellow());
            } else {
                let _ = machine_output;
            }
        }
    });
    (tx, handle)
}

async fn finish_events(tx: mpsc::Sender<DiscoveryEvent>, handle: tokio::task::JoinHandle<()>) {
    drop(tx);
    let _ = handle.await;
}

fn emit_warnings(warnings: &[String]) {
    for warning in warnings {
        eprintln!("{}", format!("[warning] {warning}").yellow());
    }
}

async fn run_list(
    client: &GcpClient,
    adapter: &SecretAdapter,
    profile: Option<&Profile>,
    args: ListArgs,
) -> Result<()> {
    let labels = parse_label_filters(&args.labels)?;
    let (spec, tree, mut warnings) = resolve_scope(client, &args.scope, profile).await?;
    emit_warnings(&warnings);

    let cmek = if args.cmek {
        Some(true)
    } else if args.google_managed {
        Some(false)
    } else {
        None
    };

    let filter = SecretFilter {
        name_contains: args.name,
        project: None,
        labels,
        only_with_findings: args.only_with_findings,
        cmek,
        audit_config: SecretAuditConfig::default(),
    };

    let machine = args.json || args.csv;
    let (tx, handle) = spawn_event_printer(machine);
    let batch = adapter
        .discover(&tree, &filter, args.with_versions, Some(tx.clone()))
        .await?;
    finish_events(tx, handle).await;
    warnings.extend(batch.warnings.clone());

    if args.json {
        let out = json!({
            "scope": spec.label(),
            "count": batch.items.len(),
            "projects": batch.projects,
            "warnings": warnings,
            "items": batch.items,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else if args.csv {
        render_list_csv(&batch.items, args.with_versions);
    } else {
        render_list_table(&batch.items, args.with_versions);
        eprintln!(
            "{}",
            format!(
                "{} secret(s) across {} project(s) — scope: {}",
                batch.items.len(),
                batch.projects.len(),
                spec.label()
            )
            .dimmed()
        );
    }
    Ok(())
}

fn render_list_table(items: &[SecretInventoryItem], with_versions: bool) {
    let mut table = Table::new();
    table.set_header(vec![
        "Project",
        "Secret",
        "Replication",
        "CMEK",
        "Versions",
        "Rotation",
        "Expire Time",
        "Labels",
        "Findings",
    ]);
    for item in items {
        let s = &item.secret;
        let cmek = if s.cmek_keys.is_empty() {
            "Google".to_string()
        } else {
            format!("CMEK ({})", s.cmek_keys.len())
        };
        let versions = if with_versions {
            format!(
                "{}E/{}D/{}X",
                item.enabled_count, item.disabled_count, item.destroyed_count
            )
        } else {
            "-".to_string()
        };
        let findings_cell = if item.findings.is_empty() {
            Cell::new("0").fg(Color::Green)
        } else {
            let max_sev = item
                .findings
                .iter()
                .map(|f| f.severity)
                .max_by_key(|s| severity_rank(*s))
                .unwrap_or(SecretHygieneSeverity::Info);
            Cell::new(item.findings.len()).fg(severity_color(max_sev))
        };
        table.add_row(vec![
            Cell::new(&s.project),
            Cell::new(&s.secret_id),
            Cell::new(&s.replication_summary),
            Cell::new(cmek),
            Cell::new(versions),
            Cell::new(s.rotation_period.as_deref().unwrap_or("-")),
            Cell::new(s.expire_time.as_deref().unwrap_or("-")),
            Cell::new(format_labels(&s.labels)),
            findings_cell,
        ]);
    }
    println!("{table}");
}

fn render_list_csv(items: &[SecretInventoryItem], with_versions: bool) {
    println!(
        "project,secret_id,replication,cmek,enabled_versions,disabled_versions,destroyed_versions,expire_time,rotation_period,labels,findings,create_time"
    );
    for item in items {
        let s = &item.secret;
        let cmek = if s.cmek_keys.is_empty() {
            "false"
        } else {
            "true"
        };
        let (enabled, disabled, destroyed) = if with_versions {
            (
                item.enabled_count.to_string(),
                item.disabled_count.to_string(),
                item.destroyed_count.to_string(),
            )
        } else {
            (String::new(), String::new(), String::new())
        };
        let row = [
            csv_escape(&s.project),
            csv_escape(&s.secret_id),
            csv_escape(&s.replication_summary),
            cmek.to_string(),
            enabled,
            disabled,
            destroyed,
            csv_escape(s.expire_time.as_deref().unwrap_or("")),
            csv_escape(s.rotation_period.as_deref().unwrap_or("")),
            csv_escape(&format_labels(&s.labels)),
            item.findings.len().to_string(),
            csv_escape(s.create_time.as_deref().unwrap_or("")),
        ];
        println!("{}", row.join(","));
    }
}

async fn run_inspect(client: &GcpClient, base: &str, args: InspectArgs) -> Result<()> {
    let secret_id = normalize_secret_id(&args.secret)?;
    let secret = get_secret(client, base, &args.project, &secret_id).await?;
    let versions = list_versions(client, base, &args.project, &secret_id).await?;
    let now = jiff::Timestamp::now().to_string();
    let cfg = SecretAuditConfig {
        max_enabled_versions: args.max_enabled,
        expiry_warn_days: args.expiry_warn_days,
    };
    let findings = audit_secret_hygiene(&secret, Some(&versions), &now, &cfg);

    let enabled = versions
        .iter()
        .filter(|v| v.state == SecretVersionState::Enabled)
        .count();
    let disabled = versions
        .iter()
        .filter(|v| v.state == SecretVersionState::Disabled)
        .count();
    let destroyed = versions
        .iter()
        .filter(|v| v.state == SecretVersionState::Destroyed)
        .count();

    if args.json {
        let out = json!({
            "secret": secret,
            "versions": versions,
            "counts": {
                "total": versions.len(),
                "enabled": enabled,
                "disabled": disabled,
                "destroyed": destroyed,
            },
            "findings": findings,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        render_inspect(&secret, &versions, &findings, enabled, disabled, destroyed);
    }
    Ok(())
}

fn render_inspect(
    secret: &SecretRecord,
    versions: &[SecretVersionRecord],
    findings: &[SecretHygieneFinding],
    enabled: usize,
    disabled: usize,
    destroyed: usize,
) {
    println!("{}", secret.name.bold());
    println!("  project:         {}", secret.project);
    println!("  secret_id:       {}", secret.secret_id);
    if let Some(ct) = &secret.create_time {
        println!("  created:         {ct}");
    }
    println!("  replication:     {}", secret.replication_summary);
    if secret.cmek_keys.is_empty() {
        println!("  encryption:      Google-managed");
    } else {
        println!("  encryption:      CMEK ({})", secret.cmek_keys.join(", "));
    }
    println!(
        "  rotation_period: {}",
        secret.rotation_period.as_deref().unwrap_or("(none)")
    );
    if let Some(next_rot) = &secret.next_rotation_time {
        println!("  next_rotation:   {next_rot}");
    }
    println!(
        "  expire_time:     {}",
        secret.expire_time.as_deref().unwrap_or("(none)")
    );
    if let Some(ttl) = &secret.ttl {
        println!("  ttl:             {ttl}");
    }
    if let Some(etag) = &secret.etag {
        println!("  etag:            {etag}");
    }
    println!("  labels:          {}", format_labels(&secret.labels));
    if !secret.version_aliases.is_empty() {
        println!(
            "  version_aliases: {}",
            format_labels(&secret.version_aliases)
        );
    }

    println!();
    println!(
        "{}",
        format!(
            "Versions ({} total: {enabled} enabled, {disabled} disabled, {destroyed} destroyed):",
            versions.len()
        )
        .bold()
    );
    render_versions_table(versions);

    println!();
    println!(
        "{}",
        format!("Hygiene findings ({}):", findings.len()).bold()
    );
    if findings.is_empty() {
        println!("  {}", "No hygiene findings.".green());
    } else {
        for f in findings {
            let badge = format!("[{}]", severity_label(f.severity));
            let colored_badge = match f.severity {
                SecretHygieneSeverity::High => badge.red().bold().to_string(),
                SecretHygieneSeverity::Medium => badge.yellow().bold().to_string(),
                SecretHygieneSeverity::Low => badge.cyan().to_string(),
                SecretHygieneSeverity::Info => badge.dimmed().to_string(),
            };
            println!("  {colored_badge} {} — {}", f.kind.code(), f.title.bold());
            println!("    {}", f.detail);
            println!("    recommendation: {}", f.recommendation.dimmed());
        }
    }
}

async fn run_versions(client: &GcpClient, base: &str, args: VersionsArgs) -> Result<()> {
    let secret_id = normalize_secret_id(&args.secret)?;
    let mut versions = list_versions(client, base, &args.project, &secret_id).await?;
    if let Some(state_filter) = args.state {
        versions.retain(|v| state_filter.matches(v.state));
    }

    if args.json {
        let out = json!({
            "project": args.project,
            "secret_id": secret_id,
            "count": versions.len(),
            "versions": versions,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        render_versions_table(&versions);
        eprintln!(
            "{}",
            format!(
                "{} version(s) for projects/{}/secrets/{secret_id}",
                versions.len(),
                args.project
            )
            .dimmed()
        );
    }
    Ok(())
}

fn render_versions_table(versions: &[SecretVersionRecord]) {
    let mut table = Table::new();
    table.set_header(vec![
        "Version",
        "State",
        "Create Time",
        "Destroy Time",
        "Scheduled Destroy",
        "ETag",
    ]);
    for v in versions {
        let state_color = match v.state {
            SecretVersionState::Enabled => Color::Green,
            SecretVersionState::Disabled => Color::Yellow,
            SecretVersionState::Destroyed => Color::Red,
            SecretVersionState::Unknown => Color::DarkGrey,
        };
        table.add_row(vec![
            Cell::new(&v.version_id),
            Cell::new(v.state.as_str()).fg(state_color),
            Cell::new(v.create_time.as_deref().unwrap_or("-")),
            Cell::new(v.destroy_time.as_deref().unwrap_or("-")),
            Cell::new(v.scheduled_destroy_time.as_deref().unwrap_or("-")),
            Cell::new(v.etag.as_deref().unwrap_or("-")),
        ]);
    }
    println!("{table}");
}

#[derive(Debug, Clone, Serialize)]
struct AuditFindingRow {
    project: String,
    secret_id: String,
    secret_name: String,
    code: &'static str,
    severity: SecretHygieneSeverity,
    title: String,
    detail: String,
    recommendation: String,
}

async fn run_audit(
    client: &GcpClient,
    adapter: &SecretAdapter,
    profile: Option<&Profile>,
    args: AuditArgs,
) -> Result<()> {
    let labels = parse_label_filters(&args.labels)?;
    let (spec, tree, mut warnings) = resolve_scope(client, &args.scope, profile).await?;
    emit_warnings(&warnings);

    let audit_config = SecretAuditConfig {
        max_enabled_versions: args.max_enabled,
        expiry_warn_days: args.expiry_warn_days,
    };
    let filter = SecretFilter {
        name_contains: args.name,
        project: None,
        labels,
        only_with_findings: false,
        cmek: None,
        audit_config,
    };

    let (tx, handle) = spawn_event_printer(args.json);
    let batch = adapter
        .discover(&tree, &filter, true, Some(tx.clone()))
        .await?;
    finish_events(tx, handle).await;
    warnings.extend(batch.warnings.clone());

    let min_rank = args.min_severity.rank();
    let mut rows = Vec::new();
    let mut secrets_with_findings = 0usize;
    let mut high = 0usize;
    let mut medium = 0usize;
    let mut low = 0usize;
    let mut info = 0usize;

    for item in &batch.items {
        let mut matched_any = false;
        for f in &item.findings {
            if severity_rank(f.severity) < min_rank {
                continue;
            }
            matched_any = true;
            match f.severity {
                SecretHygieneSeverity::High => high += 1,
                SecretHygieneSeverity::Medium => medium += 1,
                SecretHygieneSeverity::Low => low += 1,
                SecretHygieneSeverity::Info => info += 1,
            }
            rows.push(AuditFindingRow {
                project: item.secret.project.clone(),
                secret_id: item.secret.secret_id.clone(),
                secret_name: item.secret.name.clone(),
                code: f.kind.code(),
                severity: f.severity,
                title: f.title.clone(),
                detail: f.detail.clone(),
                recommendation: f.recommendation.clone(),
            });
        }
        if matched_any {
            secrets_with_findings += 1;
        }
    }

    rows.sort_by(|a, b| {
        severity_rank(b.severity)
            .cmp(&severity_rank(a.severity))
            .then_with(|| a.project.cmp(&b.project))
            .then_with(|| a.secret_id.cmp(&b.secret_id))
            .then_with(|| a.code.cmp(b.code))
    });

    if args.json {
        let out = json!({
            "scope": spec.label(),
            "config": {
                "max_enabled_versions": audit_config.max_enabled_versions,
                "expiry_warn_days": audit_config.expiry_warn_days,
                "min_severity": args.min_severity.as_str(),
            },
            "summary": {
                "projects": batch.projects.len(),
                "secrets_scanned": batch.items.len(),
                "secrets_with_findings": secrets_with_findings,
                "total_findings": rows.len(),
                "high": high,
                "medium": medium,
                "low": low,
                "info": info,
            },
            "warnings": warnings,
            "findings": rows,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        render_audit_table(&rows);
        eprintln!(
            "{}",
            format!(
                "audited {} secret(s) across {} project(s): {} finding(s) (high={high}, medium={medium}, low={low}, info={info})",
                batch.items.len(),
                batch.projects.len(),
                rows.len(),
            )
            .dimmed()
        );
    }
    Ok(())
}

fn render_audit_table(rows: &[AuditFindingRow]) {
    let mut table = Table::new();
    table.set_header(vec![
        "Severity",
        "Code",
        "Project",
        "Secret",
        "Title",
        "Detail",
        "Recommendation",
    ]);
    for r in rows {
        table.add_row(vec![
            Cell::new(severity_label(r.severity)).fg(severity_color(r.severity)),
            Cell::new(r.code),
            Cell::new(&r.project),
            Cell::new(&r.secret_id),
            Cell::new(&r.title),
            Cell::new(&r.detail),
            Cell::new(&r.recommendation),
        ]);
    }
    println!("{table}");
}

async fn run_access(client: &GcpClient, base: &str, args: AccessArgs) -> Result<()> {
    let secret_id = normalize_secret_id(&args.secret)?;
    let version_id = normalize_version_id(&args.version)?;

    if !args.reveal && !args.fingerprint_only {
        // Default safe path: metadata-only get_version — NEVER calls :access!
        let ver = get_version(client, base, &args.project, &secret_id, &version_id).await?;
        if args.json {
            let out = json!({
                "project": args.project,
                "secret_id": secret_id,
                "version_id": ver.version_id,
                "state": ver.state,
                "create_time": ver.create_time,
                "revealed": false,
                "payload": MASKED_PLACEHOLDER,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        } else {
            println!("project:  {}", args.project);
            println!("secret:   {secret_id}");
            println!("version:  {} (state: {})", ver.version_id, ver.state);
            if let Some(ct) = &ver.create_time {
                println!("created:  {ct}");
            }
            println!("payload:  {}", MASKED_PLACEHOLDER.yellow());
            eprintln!(
                "{}",
                "Hint: pass --reveal to access and display plaintext, or --fingerprint-only for SHA-256 without plaintext."
                    .dimmed()
            );
        }
        return Ok(());
    }

    // Explicit --fingerprint-only or --reveal: fetch payload via :access.
    // SECURITY: NEVER log or trace payload bytes.
    let payload =
        access_secret_version(client, base, &args.project, &secret_id, &version_id).await?;
    let byte_len = payload.len();
    let sha256 = payload.sha256_hex();

    if args.fingerprint_only {
        // Drop payload immediately so memory is zeroized before rendering output.
        drop(payload);
        if args.json {
            let out = json!({
                "project": args.project,
                "secret_id": secret_id,
                "version_id": version_id,
                "byte_len": byte_len,
                "sha256": sha256,
                "revealed": false,
                "payload": MASKED_PLACEHOLDER,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        } else {
            println!("project:  {}", args.project);
            println!("secret:   {secret_id}");
            println!("version:  {version_id}");
            println!("byte_len: {byte_len}");
            println!("sha256:   {sha256}");
            println!("payload:  {}", MASKED_PLACEHOLDER.yellow());
        }
        return Ok(());
    }

    // --reveal is explicitly set.
    if args.raw {
        let mut stdout = io::stdout().lock();
        stdout.write_all(payload.as_bytes())?;
        stdout.flush()?;
    } else if args.json {
        let out = json!({
            "project": args.project,
            "secret_id": secret_id,
            "version_id": version_id,
            "byte_len": byte_len,
            "sha256": sha256,
            "payload": payload.utf8_lossy(),
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!("project:  {}", args.project);
        println!("secret:   {secret_id}");
        println!("version:  {version_id}");
        println!("byte_len: {byte_len}");
        println!("sha256:   {sha256}");
        println!("payload:");
        println!("{}", payload.utf8_lossy());
    }
    Ok(())
}

async fn run_add_version(adapter: &SecretAdapter, args: AddVersionArgs) -> Result<()> {
    let secret_id = normalize_secret_id(&args.secret)?;
    let (bytes, used_stdin) = if let Some(path) = &args.file {
        let data = tokio::fs::read(path)
            .await
            .with_context(|| format!("failed to read secret payload file {}", path.display()))?;
        (data, false)
    } else if args.stdin {
        let mut buf = Vec::new();
        tokio::io::stdin()
            .read_to_end(&mut buf)
            .await
            .context("failed to read secret payload from stdin")?;
        (buf, true)
    } else {
        bail!("specify either --file <path> or --stdin for secret payload bytes");
    };

    let payload = SecretPayload::new(bytes);
    let op = SecretMutation::AddVersion {
        project: args.project,
        secret_id,
        payload,
    };

    // Never prompt on stdin when stdin was consumed for the payload.
    run_mutation(adapter, op, args.apply, false, !used_stdin).await
}

async fn run_set_policy(adapter: &SecretAdapter, args: SetPolicyArgs) -> Result<()> {
    let secret_id = normalize_secret_id(&args.secret)?;

    let expire_time = if args.clear_expire_time {
        Some(None)
    } else if let Some(raw_ts) = args.expire_time {
        let trimmed = raw_ts.trim().to_string();
        trimmed
            .parse::<jiff::Timestamp>()
            .with_context(|| format!("invalid RFC3339 --expire-time '{trimmed}'"))?;
        Some(Some(trimmed))
    } else {
        None
    };

    let rotation_period = if args.clear_rotation_period {
        Some(None)
    } else if let Some(raw_dur) = args.rotation_period {
        let trimmed = raw_dur.trim().to_string();
        if trimmed.is_empty() {
            bail!("--rotation-period must not be empty");
        }
        Some(Some(trimmed))
    } else {
        None
    };

    let mut labels_patch: BTreeMap<String, Option<String>> = BTreeMap::new();
    for (k, v) in parse_label_filters(&args.labels)? {
        labels_patch.insert(k, Some(v));
    }
    for key in args.remove_labels {
        let trimmed = key.trim();
        if trimmed.is_empty() {
            bail!("--remove-label key must not be empty");
        }
        labels_patch.insert(trimmed.to_string(), None);
    }

    if expire_time.is_none() && rotation_period.is_none() && labels_patch.is_empty() {
        bail!(
            "specify at least one policy change (--expire-time, --clear-expire-time, --rotation-period, --clear-rotation-period, --label, or --remove-label)"
        );
    }

    let op = SecretMutation::UpdatePolicy {
        project: args.project,
        secret_id,
        expire_time,
        rotation_period,
        labels_patch,
    };

    run_mutation(adapter, op, args.apply, false, true).await
}

async fn run_mutation(
    adapter: &SecretAdapter,
    op: SecretMutation,
    apply: ApplyArgs,
    permanent_destroy_warning: bool,
    allow_prompt: bool,
) -> Result<()> {
    let plan = adapter.plan_secret_mutations(vec![op]).await?;
    let dry_run = !apply.apply;

    if permanent_destroy_warning {
        let msg = "WARNING: destroying a secret version is PERMANENT and IRREVERSIBLE — payload data cannot be recovered.";
        if apply.json {
            eprintln!("{}", msg.red().bold());
        } else {
            println!("{}", msg.red().bold());
        }
    }

    if dry_run {
        eprintln!(
            "{}",
            "[dry-run] no changes applied; pass --apply (or --yes) to execute".yellow()
        );
        if apply.json {
            // apply_secret_mutations with dry_run: true dispatches ZERO writes and
            // emits a structured report containing only safe FieldDiffs (never plaintext).
            let report = adapter
                .apply_secret_mutations(
                    &plan,
                    &ApplyOptions {
                        dry_run: true,
                        ..Default::default()
                    },
                )
                .await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            render_plan(&plan.changes, true);
        }
        return Ok(());
    }

    if !apply.json {
        render_plan(&plan.changes, false);
    }

    let proceed = confirm_apply(apply.json, allow_prompt, permanent_destroy_warning)?;
    if !proceed {
        return Ok(());
    }

    let opts = ApplyOptions {
        dry_run: false,
        ..Default::default()
    };
    let report = adapter.apply_secret_mutations(&plan, &opts).await?;
    output_report(&report, apply.json)?;
    fail_if_any_failed(&report)
}

fn confirm_apply(json: bool, allow_prompt: bool, permanent_destroy: bool) -> Result<bool> {
    if !json && allow_prompt && io::stdin().is_terminal() && io::stdout().is_terminal() {
        let prompt = if permanent_destroy {
            "Permanently destroy this secret version? [y/N]: "
        } else {
            "Apply these changes? [y/N]: "
        };
        eprint!("{prompt}");
        let _ = io::stderr().flush();
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        if !matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            println!("aborted; no changes applied");
            return Ok(false);
        }
    }
    Ok(true)
}

fn render_plan(changes: &[PlannedChange], dry_run: bool) {
    let title = if dry_run { "DRY-RUN plan" } else { "plan" };
    let will_change = changes
        .iter()
        .filter(|c| matches!(c.disposition, ChangeDisposition::WillChange))
        .count();
    println!(
        "{}",
        format!(
            "{title}: {will_change} change(s), {} target row(s)",
            changes.len()
        )
        .bold()
    );
    let mut table = Table::new();
    table.set_header(vec![
        "Disposition",
        "Resource",
        "Action",
        "Field",
        "Before",
        "After",
    ]);
    for change in changes {
        let (disposition, color) = match &change.disposition {
            ChangeDisposition::WillChange => ("will change".to_string(), Color::Yellow),
            ChangeDisposition::Unchanged => ("unchanged".to_string(), Color::DarkGrey),
            ChangeDisposition::NotApplicable { reason } => (format!("n/a: {reason}"), Color::Red),
        };
        let resource = change.resource_id.display_key();
        if change.fields.is_empty() {
            table.add_row(vec![
                Cell::new(disposition).fg(color),
                Cell::new(resource),
                Cell::new(&change.action),
                Cell::new("-"),
                Cell::new(""),
                Cell::new(""),
            ]);
        } else {
            for field in &change.fields {
                table.add_row(vec![
                    Cell::new(disposition.clone()).fg(color),
                    Cell::new(&resource),
                    Cell::new(&change.action),
                    Cell::new(&field.field),
                    Cell::new(&field.before),
                    Cell::new(&field.after),
                ]);
            }
        }
    }
    println!("{table}");
}

fn render_report(report: &BatchMutationReport) {
    let mut table = Table::new();
    table.set_header(vec!["Resource", "Status", "Detail"]);
    for result in &report.results {
        let resource = result
            .get("resource")
            .and_then(Value::as_str)
            .unwrap_or("-");
        let status = result.get("status").and_then(Value::as_str).unwrap_or("-");
        let detail = result
            .get("error")
            .and_then(Value::as_str)
            .or_else(|| result.get("action").and_then(Value::as_str))
            .unwrap_or("");
        let color = match status {
            "applied" | "ok" | "success" => Color::Green,
            "failed" | "error" => Color::Red,
            _ => Color::Yellow,
        };
        table.add_row(vec![
            Cell::new(resource),
            Cell::new(status).fg(color),
            Cell::new(detail),
        ]);
    }
    println!("{table}");
    let counts = report
        .counts
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ");
    let label = if report.dry_run { "dry-run" } else { "apply" };
    println!("{}", format!("{label} {}: {counts}", report.service).bold());
    emit_warnings(&report.warnings);
}

fn output_report(report: &BatchMutationReport, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(report)?);
    } else {
        render_report(report);
    }
    Ok(())
}

fn fail_if_any_failed(report: &BatchMutationReport) -> Result<()> {
    let failed = report.counts.get("failed").copied().unwrap_or(0);
    if failed > 0 {
        bail!("{failed} mutation(s) failed");
    }
    Ok(())
}

fn normalize_secret_id(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        bail!("secret ID must not be empty");
    }
    if trimmed.contains("/versions/") {
        bail!("secret argument should be a secret ID, not a version path (use --version)");
    }
    let id = trimmed
        .rsplit_once("/secrets/")
        .map(|(_, tail)| tail)
        .unwrap_or(trimmed);
    if id.is_empty() || id.contains('/') {
        bail!("invalid secret ID '{raw}'");
    }
    Ok(id.to_string())
}

fn normalize_version_id(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        bail!("version ID must not be empty");
    }
    let id = trimmed
        .rsplit_once("/versions/")
        .map(|(_, tail)| tail)
        .unwrap_or(trimmed);
    if id.is_empty() || id.contains('/') {
        bail!("invalid version ID '{raw}'");
    }
    Ok(id.to_string())
}

fn parse_label_filters(raw: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for entry in raw {
        let (k, v) = entry
            .split_once('=')
            .ok_or_else(|| anyhow!("invalid label '{entry}': expected k=v format"))?;
        let k = k.trim();
        if k.is_empty() {
            bail!("invalid label '{entry}': key must not be empty");
        }
        map.insert(k.to_string(), v.trim().to_string());
    }
    Ok(map)
}

fn format_labels(labels: &BTreeMap<String, String>) -> String {
    if labels.is_empty() {
        return "-".to_string();
    }
    labels
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn csv_escape(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

fn severity_rank(s: SecretHygieneSeverity) -> u8 {
    match s {
        SecretHygieneSeverity::Info => 0,
        SecretHygieneSeverity::Low => 1,
        SecretHygieneSeverity::Medium => 2,
        SecretHygieneSeverity::High => 3,
    }
}

fn severity_label(s: SecretHygieneSeverity) -> &'static str {
    match s {
        SecretHygieneSeverity::High => "HIGH",
        SecretHygieneSeverity::Medium => "MEDIUM",
        SecretHygieneSeverity::Low => "LOW",
        SecretHygieneSeverity::Info => "INFO",
    }
}

fn severity_color(s: SecretHygieneSeverity) -> Color {
    match s {
        SecretHygieneSeverity::High => Color::Red,
        SecretHygieneSeverity::Medium => Color::Yellow,
        SecretHygieneSeverity::Low => Color::Cyan,
        SecretHygieneSeverity::Info => Color::DarkGrey,
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Parser)]
    struct Harness {
        #[command(subcommand)]
        cmd: SecretsCommand,
    }

    #[test]
    fn parse_list_filters() {
        let parsed = Harness::try_parse_from([
            "secrets",
            "list",
            "-p",
            "demo-proj",
            "--name",
            "db",
            "--label",
            "env=prod",
            "--label",
            "tier=core",
            "--with-versions",
            "--json",
        ])
        .unwrap();
        match parsed.cmd {
            SecretsCommand::List(a) => {
                assert_eq!(a.scope.project, vec!["demo-proj"]);
                assert_eq!(a.name.as_deref(), Some("db"));
                assert_eq!(a.labels, vec!["env=prod", "tier=core"]);
                assert!(a.with_versions);
                assert!(a.json);
                assert!(!a.csv);
            }
            _ => panic!("expected list"),
        }
    }

    #[test]
    fn parse_list_json_and_csv_conflict() {
        let err = Harness::try_parse_from(["secrets", "list", "-p", "demo", "--json", "--csv"]);
        assert!(err.is_err());
    }

    #[test]
    fn parse_audit_flags() {
        let parsed = Harness::try_parse_from([
            "secrets",
            "audit",
            "--org",
            "111111",
            "--max-enabled",
            "5",
            "--expiry-warn-days",
            "14",
            "--min-severity",
            "medium",
            "--json",
        ])
        .unwrap();
        match parsed.cmd {
            SecretsCommand::Audit(a) => {
                assert_eq!(a.scope.org.as_deref(), Some("111111"));
                assert_eq!(a.max_enabled, 5);
                assert_eq!(a.expiry_warn_days, 14);
                assert_eq!(a.min_severity, MinSeverityArg::Medium);
                assert!(a.json);
            }
            _ => panic!("expected audit"),
        }
    }

    #[test]
    fn parse_access_defaults_to_masked_latest() {
        let parsed =
            Harness::try_parse_from(["secrets", "access", "api-key", "-p", "demo"]).unwrap();
        match parsed.cmd {
            SecretsCommand::Access(a) => {
                assert_eq!(a.secret, "api-key");
                assert_eq!(a.project, "demo");
                assert_eq!(a.version, "latest");
                assert!(!a.reveal);
                assert!(!a.raw);
                assert!(!a.fingerprint_only);
            }
            _ => panic!("expected access"),
        }
    }

    #[test]
    fn parse_add_version_requires_file_or_stdin_only() {
        assert!(Harness::try_parse_from(["secrets", "add-version", "s1", "-p", "demo"]).is_err());
        assert!(
            Harness::try_parse_from([
                "secrets",
                "add-version",
                "s1",
                "-p",
                "demo",
                "--file",
                "a.txt",
                "--stdin",
            ])
            .is_err()
        );
        // Plaintext positional / --value flag must not exist.
        assert!(
            Harness::try_parse_from([
                "secrets",
                "add-version",
                "s1",
                "-p",
                "demo",
                "--value",
                "secret",
            ])
            .is_err()
        );
        let ok = Harness::try_parse_from([
            "secrets",
            "add-version",
            "s1",
            "-p",
            "demo",
            "--stdin",
            "--yes",
        ])
        .unwrap();
        match ok.cmd {
            SecretsCommand::AddVersion(a) => {
                assert!(a.stdin);
                assert!(a.apply.apply);
            }
            _ => panic!("expected add-version"),
        }
    }

    #[test]
    fn parse_set_policy_conflicts() {
        assert!(
            Harness::try_parse_from([
                "secrets",
                "set-policy",
                "s1",
                "-p",
                "demo",
                "--expire-time",
                "2027-01-01T00:00:00Z",
                "--clear-expire-time",
            ])
            .is_err()
        );
        assert!(
            Harness::try_parse_from([
                "secrets",
                "set-policy",
                "s1",
                "-p",
                "demo",
                "--rotation-period",
                "86400s",
                "--clear-rotation-period",
            ])
            .is_err()
        );
    }

    #[test]
    fn normalize_secret_and_version_ids() {
        assert_eq!(normalize_secret_id("db-pass").unwrap(), "db-pass");
        assert_eq!(
            normalize_secret_id("projects/p1/secrets/db-pass").unwrap(),
            "db-pass"
        );
        assert!(normalize_secret_id("projects/p1/secrets/db-pass/versions/1").is_err());
        assert_eq!(normalize_version_id("latest").unwrap(), "latest");
        assert_eq!(
            normalize_version_id("projects/p1/secrets/db-pass/versions/3").unwrap(),
            "3"
        );
    }

    #[test]
    fn csv_escape_quotes_special_chars() {
        assert_eq!(csv_escape("plain"), "plain");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\"");
    }

    #[test]
    fn parse_labels_validates_format() {
        let map = parse_label_filters(&["env=prod".into(), "team=core".into()]).unwrap();
        assert_eq!(map.get("env").map(String::as_str), Some("prod"));
        assert_eq!(map.get("team").map(String::as_str), Some("core"));
        assert!(parse_label_filters(&["missing-equals".into()]).is_err());
        assert!(parse_label_filters(&["=empty-key".into()]).is_err());
    }
}
