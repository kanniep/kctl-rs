//! Scriptable AWS CLI subcommands: `kctl aws resources|ec2|rds|s3`.
//!
//! Safe by default (dry-run unless `--apply` / `--yes`, respects `--readonly`
//! and `defaults.readonly`), multi-scope (`--org`, `--ou`, `-a/--account`,
//! `--accounts-file`, `--region`), and machine-readable `--json` on stdout.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::bail;
use clap::{Args, Subcommand, ValueEnum};
use comfy_table::{Cell, Color, Table};
use futures::stream::{self, StreamExt};
use kctl_aws::services::s3::{self, S3BucketRow, S3Mutation, S3StorageAdapter};
use kctl_aws::services::{ec2, rds};
use kctl_aws::{AwsAuthConfig, AwsBackend, AwsClient};
use kctl_cloud::storage::{
    BucketHardeningSpec, DEFAULT_PREVIEW_MAX_BYTES, EncryptionKind, PublicAccessPrevention,
    StorageFinding, StorageSeverity,
};
use kctl_cloud::{
    ApplyOptions, CloudProvider, CloudScopeQuery, CloudScopeTree, ProviderBackend, ScopeRoot,
};
use kctl_core::config::{active_profile, load_config};
use kctl_core::redact::redact_text;
use owo_colors::OwoColorize;
use serde_json::{Value, json};

use crate::commands::storage::{
    ApplyArgs as StorageApplyArgs, MinSeverityArg, count_findings_by_severity, csv_escape,
    emit_warnings, fail_if_any_failed, format_bytes, normalize_bucket_name, output_report,
    render_audit_table, render_ls_table, render_plan, render_preview_output, write_raw_preview,
};

/// Bounded concurrent fan-out for AWS CLI multi-target discovery reads.
const AWS_CLI_CONCURRENCY: usize = 16;

/// Shared AWS multi-account / multi-region scope flags.
#[derive(Debug, Clone, Args, Default)]
pub struct AwsScopeArgs {
    /// AWS Organization ID (`o-*`) or Root ID (`r-*`).
    #[arg(long, value_name = "ORG_ID")]
    pub org: Option<String>,
    /// AWS Organizational Unit ID (`ou-*`), repeatable.
    #[arg(long, value_name = "OU_ID")]
    pub ou: Vec<String>,
    /// AWS Account ID (12-digit), repeatable.
    #[arg(short = 'a', long = "account", value_name = "ACCOUNT_ID")]
    pub account: Vec<String>,
    /// File containing one AWS Account ID per line (`#` comments ignored).
    #[arg(long, value_name = "PATH")]
    pub accounts_file: Option<PathBuf>,
    /// AWS region(s) to scan (repeatable; defaults to profile `[aws].default_regions`).
    #[arg(short = 'r', long = "region", value_name = "REGION")]
    pub region: Vec<String>,
    /// AWS CLI profile name (overrides `AWS_PROFILE` and profile `[aws].profile`).
    #[arg(long, value_name = "PROFILE")]
    pub profile: Option<String>,
    /// Cross-account IAM role name to assume in member accounts.
    #[arg(long, value_name = "ROLE")]
    pub assume_role: Option<String>,
    /// Emit machine-readable JSON on stdout.
    #[arg(long)]
    pub json: bool,
}

impl AwsScopeArgs {
    pub async fn to_query(&self) -> anyhow::Result<CloudScopeQuery> {
        let mut roots = Vec::new();
        if let Some(org) = &self.org {
            roots.push(ScopeRoot::Root(org.clone()));
        }
        for ou in &self.ou {
            roots.push(ScopeRoot::Group(ou.clone()));
        }
        for acct in &self.account {
            roots.push(ScopeRoot::Unit(acct.clone()));
        }
        if let Some(path) = &self.accounts_file {
            let text = tokio::fs::read_to_string(path).await?;
            for line in text.lines() {
                let t = line.trim();
                if !t.is_empty() && !t.starts_with('#') {
                    roots.push(ScopeRoot::Unit(t.to_string()));
                }
            }
        }
        let accessible = roots.is_empty();
        Ok(CloudScopeQuery {
            provider: Some(CloudProvider::Aws),
            roots,
            regions: self.region.clone(),
            env_mode: None,
            recursive: true,
            accessible,
        })
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Ec2ActionArg {
    Start,
    Stop,
    Reboot,
}

impl From<Ec2ActionArg> for ec2::Ec2Action {
    fn from(v: Ec2ActionArg) -> Self {
        match v {
            Ec2ActionArg::Start => Self::Start,
            Ec2ActionArg::Stop => Self::Stop,
            Ec2ActionArg::Reboot => Self::Reboot,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum AwsCommand {
    /// Fleet-wide AWS resource search via Resource Explorer 2.
    Resources {
        #[command(flatten)]
        scope: AwsScopeArgs,
    },
    /// List EC2 instances or plan/apply lifecycle actions (start|stop|reboot).
    Ec2 {
        #[command(flatten)]
        scope: AwsScopeArgs,
        /// Optional lifecycle mutation (dry-run by default unless --apply/--yes).
        #[arg(long, value_enum)]
        action: Option<Ec2ActionArg>,
        /// Filter instance IDs when applying a mutation (repeatable).
        #[arg(long = "instance-id", value_name = "ID")]
        instance_ids: Vec<String>,
        /// Execute mutations (defaults to dry-run).
        #[arg(long, alias = "yes")]
        apply: bool,
    },
    /// List RDS DB instances or plan/apply maintenance-window updates.
    Rds {
        #[command(flatten)]
        scope: AwsScopeArgs,
        /// Desired preferred maintenance window (e.g. `sun:03:00-sun:04:00`).
        #[arg(long, value_name = "WINDOW")]
        maintenance_window: Option<String>,
        /// Apply maintenance-window modification immediately.
        #[arg(long)]
        apply_immediately: bool,
        /// Execute mutations (defaults to dry-run).
        #[arg(long, alias = "yes")]
        apply: bool,
    },
    /// Amazon S3 buckets, object browsing, streaming transfers, posture audit, and dry-run mutations.
    S3 {
        #[command(subcommand)]
        cmd: S3Command,
    },
}

/// Amazon S3 subcommands under `kctl aws s3`.
#[derive(Debug, Subcommand)]
pub enum S3Command {
    /// List S3 buckets across AWS Org / OU / Account scopes with posture metadata.
    Buckets(S3BucketsArgs),
    /// List prefixes and objects in an S3 bucket via ListObjectsV2.
    Ls(S3LsArgs),
    /// Preview the head of an S3 object via bounded HTTP Range (binary-safe, redacted by default).
    Preview(S3PreviewArgs),
    /// Stream an S3 object directly to a local file without buffering it in RAM.
    #[command(visible_alias = "download")]
    Cp(S3DownloadArgs),
    /// Stream a local file to an S3 object (dry-run by default; pass --apply/--yes to execute).
    Upload(S3UploadArgs),
    /// Delete an S3 object (dry-run by default; pass --apply/--yes to execute).
    #[command(visible_alias = "delete")]
    Rm(S3DeleteArgs),
    /// Harden S3 bucket posture (Block Public Access, versioning; dry-run by default).
    Harden(S3HardenArgs),
    /// Audit S3 bucket security posture across AWS scopes.
    Audit(S3AuditArgs),
}

/// Shared per-object/bucket S3 connection flags.
#[derive(Debug, Clone, Args, Default)]
pub struct S3TargetArgs {
    /// AWS region (defaults to AWS_REGION / profile default / us-east-1).
    #[arg(short = 'r', long = "region", value_name = "REGION")]
    pub region: Option<String>,
    /// Target AWS Account ID (optional; triggers STS AssumeRole when configured).
    #[arg(short = 'a', long = "account", value_name = "ACCOUNT_ID")]
    pub account: Option<String>,
    /// AWS CLI profile name (overrides `AWS_PROFILE` and profile `[aws].profile`).
    #[arg(long, value_name = "PROFILE")]
    pub profile: Option<String>,
    /// Cross-account IAM role name to assume in the target account.
    #[arg(long, value_name = "ROLE")]
    pub assume_role: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct S3BucketsArgs {
    #[command(flatten)]
    pub scope: AwsScopeArgs,
    /// Case-insensitive substring filter on bucket name.
    #[arg(long, value_name = "SUBSTR")]
    pub name: Option<String>,
    /// Case-insensitive exact match filter on bucket region.
    #[arg(long, value_name = "REGION")]
    pub location: Option<String>,
    /// Keep only buckets with at least one non-Info security posture finding.
    #[arg(long)]
    pub only_insecure: bool,
    /// RFC-4180 CSV output on stdout.
    #[arg(long, conflicts_with = "json")]
    pub csv: bool,
}

#[derive(Debug, Clone, Args)]
pub struct S3LsArgs {
    /// S3 bucket name (optional `s3://` prefix stripped).
    #[arg(value_name = "BUCKET")]
    pub bucket: String,
    /// Object key prefix / virtual folder path.
    #[arg(long, default_value = "", value_name = "PREFIX")]
    pub prefix: String,
    /// Continuation token returned by a previous `ls` page.
    #[arg(long, value_name = "TOKEN")]
    pub continuation_token: Option<String>,
    /// Maximum keys/prefixes to return per page.
    #[arg(long, default_value_t = 100, value_name = "N")]
    pub max_keys: u32,
    #[command(flatten)]
    pub target: S3TargetArgs,
    /// Machine-readable JSON output on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct S3PreviewArgs {
    /// S3 bucket name (optional `s3://` prefix stripped).
    #[arg(value_name = "BUCKET")]
    pub bucket: String,
    /// S3 object key.
    #[arg(value_name = "KEY")]
    pub key: String,
    /// Maximum bytes to fetch via HTTP Range (default: 65536).
    #[arg(long, default_value_t = DEFAULT_PREVIEW_MAX_BYTES, value_name = "BYTES")]
    pub max_bytes: u64,
    #[command(flatten)]
    pub target: S3TargetArgs,
    /// Write exact raw preview bytes to stdout without redaction or decoration.
    #[arg(long, conflicts_with = "json")]
    pub raw: bool,
    /// Machine-readable JSON output on stdout.
    #[arg(long, conflicts_with = "raw")]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct S3DownloadArgs {
    /// S3 bucket name (optional `s3://` prefix stripped).
    #[arg(value_name = "BUCKET")]
    pub bucket: String,
    /// S3 object key.
    #[arg(value_name = "KEY")]
    pub key: String,
    /// Local destination file path.
    #[arg(value_name = "DEST")]
    pub dest: PathBuf,
    #[command(flatten)]
    pub target: S3TargetArgs,
    /// Machine-readable JSON output on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct S3UploadArgs {
    /// Local source file path to stream.
    #[arg(value_name = "LOCAL_FILE")]
    pub local_file: PathBuf,
    /// Target S3 bucket name (optional `s3://` prefix stripped).
    #[arg(value_name = "BUCKET")]
    pub bucket: String,
    /// Destination S3 object key.
    #[arg(value_name = "KEY")]
    pub key: String,
    /// Optional MIME content type (defaults to `application/octet-stream`).
    #[arg(long, value_name = "CONTENT_TYPE")]
    pub content_type: Option<String>,
    #[command(flatten)]
    pub target: S3TargetArgs,
    #[command(flatten)]
    pub apply: StorageApplyArgs,
}

#[derive(Debug, Clone, Args)]
pub struct S3DeleteArgs {
    /// S3 bucket name (optional `s3://` prefix stripped).
    #[arg(value_name = "BUCKET")]
    pub bucket: String,
    /// S3 object key to delete.
    #[arg(value_name = "KEY")]
    pub key: String,
    #[command(flatten)]
    pub target: S3TargetArgs,
    #[command(flatten)]
    pub apply: StorageApplyArgs,
}

#[derive(Debug, Clone, Args)]
pub struct S3HardenArgs {
    /// S3 bucket name (optional `s3://` prefix stripped).
    #[arg(value_name = "BUCKET")]
    pub bucket: String,
    #[command(flatten)]
    pub target: S3TargetArgs,
    /// Enforce all four S3 Block Public Access flags.
    #[arg(long)]
    pub enforce_pap: bool,
    /// Enable S3 bucket versioning.
    #[arg(long)]
    pub versioning: bool,
    #[command(flatten)]
    pub apply: StorageApplyArgs,
}

#[derive(Debug, Clone, Args)]
pub struct S3AuditArgs {
    #[command(flatten)]
    pub scope: AwsScopeArgs,
    /// Case-insensitive substring filter on bucket name.
    #[arg(long, value_name = "SUBSTR")]
    pub name: Option<String>,
    /// Case-insensitive exact match filter on bucket region.
    #[arg(long, value_name = "REGION")]
    pub location: Option<String>,
    /// Minimum finding severity to report.
    #[arg(long, value_enum, default_value_t = MinSeverityArg::Info)]
    pub min_severity: MinSeverityArg,
}

fn env_non_empty(keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Ok(v) = std::env::var(key) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn apply_aws_endpoint_overrides(mut client: AwsClient) -> AwsClient {
    if let Some(url) = env_non_empty(&[
        "KCTL_AWS_S3_ENDPOINT",
        "AWS_ENDPOINT_URL_S3",
        "AWS_ENDPOINT_URL",
    ]) {
        client = client.with_endpoint_override("s3", url);
    }
    if let Some(url) = env_non_empty(&[
        "KCTL_AWS_ORGANIZATIONS_ENDPOINT",
        "AWS_ENDPOINT_URL_ORGANIZATIONS",
    ]) {
        client = client.with_endpoint_override("organizations", url);
    }
    if let Some(url) = env_non_empty(&["KCTL_AWS_EC2_ENDPOINT", "AWS_ENDPOINT_URL_EC2"]) {
        client = client.with_endpoint_override("ec2", url);
    }
    if let Some(url) = env_non_empty(&["KCTL_AWS_RDS_ENDPOINT", "AWS_ENDPOINT_URL_RDS"]) {
        client = client.with_endpoint_override("rds", url);
    }
    client
}

async fn build_aws_client(
    profile: Option<String>,
    assume_role: Option<String>,
) -> anyhow::Result<(Arc<AwsClient>, kctl_core::config::AwsProfile)> {
    let cfg = load_config().await?;
    let prof = active_profile(&cfg).await?;
    let aws_prof = prof.as_ref().map(|p| p.aws.clone()).unwrap_or_default();

    let auth_cfg = AwsAuthConfig {
        profile: profile.or_else(|| aws_prof.profile.clone()),
        assume_role_name: assume_role.or_else(|| aws_prof.assume_role_name.clone()),
        external_id: aws_prof.external_id.clone(),
        sts_endpoint: env_non_empty(&["KCTL_AWS_STS_ENDPOINT", "AWS_ENDPOINT_URL_STS"]),
        ..AwsAuthConfig::default()
    };
    let client = apply_aws_endpoint_overrides(AwsClient::new(auth_cfg).await?);
    Ok((Arc::new(client), aws_prof))
}

async fn build_backend(scope: &AwsScopeArgs) -> anyhow::Result<(Arc<AwsClient>, AwsBackend)> {
    let (client, aws_prof) =
        build_aws_client(scope.profile.clone(), scope.assume_role.clone()).await?;
    let regions = if !scope.region.is_empty() {
        scope.region.clone()
    } else {
        aws_prof.default_regions
    };
    let agg = aws_prof.aggregator_region.unwrap_or_else(|| {
        regions
            .first()
            .cloned()
            .unwrap_or_else(|| "us-east-1".into())
    });
    let backend = AwsBackend::new(Arc::clone(&client), agg, regions);
    Ok((client, backend))
}

pub async fn run(cmd: AwsCommand, readonly: bool) -> anyhow::Result<()> {
    match cmd {
        AwsCommand::Resources { scope } => {
            let (_, backend) = build_backend(&scope).await?;
            let query = scope.to_query().await?;
            let tree = backend.resolve_scope(&query).await?;
            let batch = backend.discover_view("re2", &tree).await?;
            render_view(&kctl_aws::RE2_VIEW, &batch, scope.json)?;
        }
        AwsCommand::Ec2 {
            scope,
            action,
            instance_ids,
            apply,
        } => {
            let (client, backend) = build_backend(&scope).await?;
            let query = scope.to_query().await?;
            let tree = backend.resolve_scope(&query).await?;
            if let Some(act) = action {
                if apply && readonly {
                    anyhow::bail!("refusing --apply in --readonly mode");
                }
                let regions = if !scope.region.is_empty() {
                    scope.region.clone()
                } else {
                    vec!["us-east-1".to_string()]
                };
                let targets = tree.scan_targets(&regions);
                let (mut instances, warnings) = collect_ec2_instances(&client, &targets).await;
                for w in &warnings {
                    eprintln!("warning: {w}");
                }
                if !instance_ids.is_empty() {
                    instances.retain(|i| instance_ids.iter().any(|id| id == &i.instance_id));
                }
                let act: ec2::Ec2Action = act.into();
                let plans = ec2::plan_instance_action(&instances, act);
                let report = ec2::apply_instance_actions(&client, &plans, act, apply).await;
                if scope.json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "AWS EC2 {} ({}): {:?}",
                        act.as_str(),
                        if report.dry_run { "DRY-RUN" } else { "APPLIED" },
                        report.counts
                    );
                }
            } else {
                let batch = backend.discover_view("ec2", &tree).await?;
                render_view(&ec2::EC2_VIEW, &batch, scope.json)?;
            }
        }
        AwsCommand::Rds {
            scope,
            maintenance_window,
            apply_immediately,
            apply,
        } => {
            let (client, backend) = build_backend(&scope).await?;
            let query = scope.to_query().await?;
            let tree = backend.resolve_scope(&query).await?;
            if let Some(win) = maintenance_window {
                if apply && readonly {
                    anyhow::bail!("refusing --apply in --readonly mode");
                }
                let regions = if !scope.region.is_empty() {
                    scope.region.clone()
                } else {
                    vec!["us-east-1".to_string()]
                };
                let targets = tree.scan_targets(&regions);
                let (dbs, warnings) = collect_rds_instances(&client, &targets).await;
                for w in &warnings {
                    eprintln!("warning: {w}");
                }
                let plans = rds::plan_maintenance_window(&dbs, &win);
                let report =
                    rds::apply_maintenance_windows(&client, &plans, &win, apply_immediately, apply)
                        .await;
                if scope.json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "AWS RDS maintenance-window ({}): {:?}",
                        if report.dry_run { "DRY-RUN" } else { "APPLIED" },
                        report.counts
                    );
                }
            } else {
                let batch = backend.discover_view("rds", &tree).await?;
                render_view(&rds::RDS_VIEW, &batch, scope.json)?;
            }
        }
        AwsCommand::S3 { cmd } => {
            run_s3(cmd, readonly).await?;
        }
    }
    Ok(())
}

fn is_s3_apply(cmd: &S3Command) -> bool {
    match cmd {
        S3Command::Upload(a) => a.apply.apply,
        S3Command::Rm(a) => a.apply.apply,
        S3Command::Harden(a) => a.apply.apply,
        S3Command::Buckets(_)
        | S3Command::Ls(_)
        | S3Command::Preview(_)
        | S3Command::Cp(_)
        | S3Command::Audit(_) => false,
    }
}

fn resolve_s3_region(explicit: Option<&str>, aws_prof: &kctl_core::config::AwsProfile) -> String {
    if let Some(r) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return r.to_string();
    }
    if let Some(r) = env_non_empty(&["AWS_REGION", "AWS_DEFAULT_REGION"]) {
        return r;
    }
    aws_prof
        .default_regions
        .first()
        .cloned()
        .unwrap_or_else(|| "us-east-1".to_string())
}

async fn resolve_s3_scope(
    backend: &AwsBackend,
    scope: &AwsScopeArgs,
) -> anyhow::Result<(CloudScopeTree, Vec<String>)> {
    let query = scope.to_query().await?;
    let has_explicit_roots = !query.roots.is_empty();
    match backend.resolve_scope(&query).await {
        Ok(tree) => {
            let warnings = tree
                .warnings
                .iter()
                .map(|w| format!("{}: {}", w.scope, w.message))
                .collect();
            Ok((tree, warnings))
        }
        Err(e) if !has_explicit_roots => {
            // Standalone account without Organizations access: fall back to caller account.
            let warn =
                format!("organizations scope discovery unavailable ({e}); scanning caller account");
            Ok((
                CloudScopeTree {
                    provider: Some(CloudProvider::Aws),
                    ..CloudScopeTree::default()
                },
                vec![warn],
            ))
        }
        Err(e) => Err(e.into()),
    }
}

fn filter_s3_rows(
    rows: Vec<S3BucketRow>,
    name: Option<&str>,
    location: Option<&str>,
    only_insecure: bool,
) -> Vec<S3BucketRow> {
    let name_q = name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let loc_q = location
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    rows.into_iter()
        .filter(|row| {
            if let Some(ref q) = name_q
                && !row.bucket.name.to_ascii_lowercase().contains(q)
            {
                return false;
            }
            if let Some(ref l) = loc_q
                && row.bucket.location.to_ascii_lowercase() != *l
            {
                return false;
            }
            !only_insecure
                || row
                    .findings
                    .iter()
                    .any(|f| f.severity != StorageSeverity::Info)
        })
        .collect()
}

async fn run_s3(cmd: S3Command, readonly: bool) -> anyhow::Result<()> {
    if readonly && is_s3_apply(&cmd) {
        bail!("read-only mode: refusing --apply (mutation commands are disabled by --readonly)");
    }

    let cfg = load_config().await?;
    if cfg.defaults.readonly && is_s3_apply(&cmd) {
        bail!(
            "read-only mode: refusing --apply (mutation commands are disabled by defaults.readonly)"
        );
    }

    match cmd {
        S3Command::Buckets(args) => run_s3_buckets(args).await,
        S3Command::Ls(args) => run_s3_ls(args).await,
        S3Command::Preview(args) => run_s3_preview(args).await,
        S3Command::Cp(args) => run_s3_download(args).await,
        S3Command::Upload(args) => run_s3_upload(args).await,
        S3Command::Rm(args) => run_s3_delete(args).await,
        S3Command::Harden(args) => run_s3_harden(args).await,
        S3Command::Audit(args) => run_s3_audit(args).await,
    }
}

async fn run_s3_buckets(args: S3BucketsArgs) -> anyhow::Result<()> {
    let (client, backend) = build_backend(&args.scope).await?;
    let (tree, mut warnings) = resolve_s3_scope(&backend, &args.scope).await?;
    let default_region = args
        .scope
        .region
        .first()
        .cloned()
        .or_else(|| env_non_empty(&["AWS_REGION", "AWS_DEFAULT_REGION"]))
        .unwrap_or_else(|| "us-east-1".to_string());

    let adapter = S3StorageAdapter::new(client, default_region);
    let discovery = adapter.discover_buckets(&tree).await?;
    warnings.extend(discovery.warnings);
    let rows = filter_s3_rows(
        discovery.rows,
        args.name.as_deref(),
        args.location.as_deref(),
        args.only_insecure,
    );

    if args.scope.json {
        let items: Vec<Value> = rows
            .iter()
            .map(|r| {
                json!({
                    "bucket": r.bucket,
                    "findings": r.findings,
                })
            })
            .collect();
        let out = json!({
            "provider": "aws",
            "count": items.len(),
            "warnings": warnings,
            "items": items,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    emit_warnings(&warnings);
    if args.csv {
        render_s3_buckets_csv(&rows);
        return Ok(());
    }

    render_s3_buckets_table(&rows);
    eprintln!(
        "{}",
        format!("{} S3 bucket(s) discovered", rows.len()).dimmed()
    );
    Ok(())
}

async fn run_s3_ls(args: S3LsArgs) -> anyhow::Result<()> {
    let bucket = normalize_bucket_name(&args.bucket, "s3://")?;
    let (client, aws_prof) =
        build_aws_client(args.target.profile.clone(), args.target.assume_role.clone()).await?;
    let region = resolve_s3_region(args.target.region.as_deref(), &aws_prof);

    let page = s3::list_objects_v2(
        &client,
        &region,
        &bucket,
        &args.prefix,
        args.continuation_token.as_deref(),
        args.max_keys,
        args.target.account.as_deref(),
    )
    .await?;

    if args.json {
        let out = json!({
            "bucket": bucket,
            "region": region,
            "prefix": args.prefix,
            "prefixes": page.prefixes,
            "objects": page.objects,
            "next_page_token": page.next_page_token,
            "truncated": page.truncated,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    render_ls_table(&page, "s3://", &bucket, "--continuation-token");
    Ok(())
}

async fn run_s3_preview(args: S3PreviewArgs) -> anyhow::Result<()> {
    let bucket = normalize_bucket_name(&args.bucket, "s3://")?;
    let key = args.key.trim_start_matches('/');
    if key.is_empty() {
        bail!("object key must not be empty");
    }

    let (client, aws_prof) =
        build_aws_client(args.target.profile.clone(), args.target.assume_role.clone()).await?;
    let region = resolve_s3_region(args.target.region.as_deref(), &aws_prof);

    let mut preview = s3::preview_object(
        &client,
        &region,
        &bucket,
        key,
        args.max_bytes,
        args.target.account.as_deref(),
    )
    .await?;

    if args.raw {
        write_raw_preview(&preview).await?;
        return Ok(());
    }

    if !preview.is_binary && !preview.bytes.is_empty() {
        let text = String::from_utf8_lossy(&preview.bytes);
        preview.bytes = redact_text(&text).into_bytes();
    }

    render_preview_output(&preview, "s3://", args.json)
}

async fn run_s3_download(args: S3DownloadArgs) -> anyhow::Result<()> {
    let bucket = normalize_bucket_name(&args.bucket, "s3://")?;
    let key = args.key.trim_start_matches('/');
    if key.is_empty() {
        bail!("object key must not be empty");
    }

    let (client, aws_prof) =
        build_aws_client(args.target.profile.clone(), args.target.assume_role.clone()).await?;
    let region = resolve_s3_region(args.target.region.as_deref(), &aws_prof);

    let written = s3::download_object_to_file(
        &client,
        &region,
        &bucket,
        key,
        &args.dest,
        args.target.account.as_deref(),
    )
    .await?;

    if args.json {
        let out = json!({
            "bucket": bucket,
            "region": region,
            "key": key,
            "dest": args.dest.display().to_string(),
            "bytes": written,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!(
            "Downloaded s3://{bucket}/{key} -> {} ({})",
            args.dest.display(),
            format_bytes(written)
        );
    }
    Ok(())
}

async fn run_s3_upload(args: S3UploadArgs) -> anyhow::Result<()> {
    let bucket = normalize_bucket_name(&args.bucket, "s3://")?;
    let key = args.key.trim_start_matches('/');
    if key.is_empty() {
        bail!("object key must not be empty");
    }

    let (client, aws_prof) =
        build_aws_client(args.target.profile.clone(), args.target.assume_role.clone()).await?;
    let region = resolve_s3_region(args.target.region.as_deref(), &aws_prof);
    let adapter = S3StorageAdapter::new(client, region.clone());

    let mutation = S3Mutation::UploadObject {
        account: args.target.account,
        region,
        bucket,
        key: key.to_string(),
        local_path: args.local_file,
        content_type: args.content_type,
    };
    execute_s3_mutation(&adapter, mutation, args.apply).await
}

async fn run_s3_delete(args: S3DeleteArgs) -> anyhow::Result<()> {
    let bucket = normalize_bucket_name(&args.bucket, "s3://")?;
    let key = args.key.trim_start_matches('/');
    if key.is_empty() {
        bail!("object key must not be empty");
    }

    let (client, aws_prof) =
        build_aws_client(args.target.profile.clone(), args.target.assume_role.clone()).await?;
    let region = resolve_s3_region(args.target.region.as_deref(), &aws_prof);
    let adapter = S3StorageAdapter::new(client, region.clone());

    let mutation = S3Mutation::DeleteObject {
        account: args.target.account,
        region,
        bucket,
        key: key.to_string(),
    };
    execute_s3_mutation(&adapter, mutation, args.apply).await
}

async fn run_s3_harden(args: S3HardenArgs) -> anyhow::Result<()> {
    let bucket = normalize_bucket_name(&args.bucket, "s3://")?;
    let (client, aws_prof) =
        build_aws_client(args.target.profile.clone(), args.target.assume_role.clone()).await?;
    let region = resolve_s3_region(args.target.region.as_deref(), &aws_prof);
    let adapter = S3StorageAdapter::new(client, region.clone());

    let spec = if !args.enforce_pap && !args.versioning {
        BucketHardeningSpec::recommended()
    } else {
        BucketHardeningSpec {
            enforce_public_access_prevention: args.enforce_pap,
            enable_uniform_access: false,
            enable_versioning: args.versioning,
        }
    };

    let mutation = S3Mutation::HardenBucket {
        account: args.target.account,
        region,
        bucket,
        spec,
    };
    execute_s3_mutation(&adapter, mutation, args.apply).await
}

async fn execute_s3_mutation(
    adapter: &S3StorageAdapter,
    mutation: S3Mutation,
    apply: StorageApplyArgs,
) -> anyhow::Result<()> {
    let plan = adapter.plan_s3_mutations(&[mutation]).await?;
    if !apply.json {
        render_plan("AWS S3 mutation plan", &plan.changes);
    }
    let opts = ApplyOptions {
        dry_run: !apply.apply,
        ..ApplyOptions::default()
    };
    let report = adapter.apply_s3_mutations(&plan, opts).await?;
    output_report(&report, apply.json)?;
    if !apply.apply && !apply.json {
        eprintln!(
            "{}",
            "dry-run complete — no writes sent. Re-run with --apply (or --yes) to execute."
                .dimmed()
        );
    }
    fail_if_any_failed(&report)
}

async fn run_s3_audit(args: S3AuditArgs) -> anyhow::Result<()> {
    let (client, backend) = build_backend(&args.scope).await?;
    let (tree, mut warnings) = resolve_s3_scope(&backend, &args.scope).await?;
    let default_region = args
        .scope
        .region
        .first()
        .cloned()
        .or_else(|| env_non_empty(&["AWS_REGION", "AWS_DEFAULT_REGION"]))
        .unwrap_or_else(|| "us-east-1".to_string());

    let adapter = S3StorageAdapter::new(client, default_region);
    let discovery = adapter.discover_buckets(&tree).await?;
    warnings.extend(discovery.warnings);
    let rows = filter_s3_rows(
        discovery.rows,
        args.name.as_deref(),
        args.location.as_deref(),
        false,
    );

    let mut finding_rows: Vec<(String, String, String, StorageFinding)> = Vec::new();
    let mut buckets_with_findings = 0usize;

    for row in &rows {
        let matched: Vec<StorageFinding> = row
            .findings
            .iter()
            .filter(|f| args.min_severity.includes(f.severity))
            .cloned()
            .collect();
        if !matched.is_empty() {
            buckets_with_findings += 1;
            for finding in matched {
                finding_rows.push((
                    row.bucket.account.clone(),
                    row.bucket.name.clone(),
                    row.bucket.location.clone(),
                    finding,
                ));
            }
        }
    }

    finding_rows.sort_by(|a, b| {
        a.3.severity
            .cmp(&b.3.severity)
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.3.code.cmp(&b.3.code))
    });

    let counts = count_findings_by_severity(finding_rows.iter().map(|r| &r.3));

    if args.scope.json {
        let findings_json: Vec<Value> = finding_rows
            .iter()
            .map(|(account, bucket, location, f)| {
                json!({
                    "account": account,
                    "bucket": bucket,
                    "location": location,
                    "severity": f.severity.as_str(),
                    "code": f.code,
                    "title": f.title,
                    "detail": f.detail,
                    "recommendation": f.recommendation,
                })
            })
            .collect();
        let out = json!({
            "provider": "aws",
            "min_severity": args.min_severity.as_str(),
            "buckets_scanned": rows.len(),
            "buckets_with_findings": buckets_with_findings,
            "finding_count": findings_json.len(),
            "by_severity": counts,
            "warnings": warnings,
            "findings": findings_json,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    emit_warnings(&warnings);
    render_audit_table("Account", &finding_rows);
    eprintln!(
        "{}",
        format!(
            "Audited {} S3 bucket(s) (min severity: {}): {} finding(s) across {} bucket(s) — critical={} high={} medium={} low={} info={}",
            rows.len(),
            args.min_severity.as_str(),
            finding_rows.len(),
            buckets_with_findings,
            counts.critical,
            counts.high,
            counts.medium,
            counts.low,
            counts.info
        )
        .dimmed()
    );
    Ok(())
}

fn render_s3_buckets_table(rows: &[S3BucketRow]) {
    let mut table = Table::new();
    table.set_header(vec![
        "Account",
        "Bucket",
        "Region",
        "Public Access",
        "Versioning",
        "Encryption",
        "Findings",
    ]);
    for row in rows {
        let b = &row.bucket;
        let pap_cell = match b.posture.public_access_prevention {
            PublicAccessPrevention::Enforced => {
                Cell::new(b.posture.public_access_prevention.as_str()).fg(Color::Green)
            }
            PublicAccessPrevention::Inherited => {
                Cell::new(b.posture.public_access_prevention.as_str()).fg(Color::Yellow)
            }
            PublicAccessPrevention::Disabled => {
                Cell::new(b.posture.public_access_prevention.as_str()).fg(Color::Red)
            }
            PublicAccessPrevention::Unknown => {
                Cell::new(b.posture.public_access_prevention.as_str()).fg(Color::DarkGrey)
            }
        };
        let versioning = match b.posture.versioning_enabled {
            Some(true) => "on",
            Some(false) => "off",
            None => "-",
        };
        let enc = match b.posture.encryption_kind {
            EncryptionKind::CustomerManaged { .. } => "SSE-KMS",
            EncryptionKind::CloudManaged => "SSE-S3",
            EncryptionKind::Unknown => "unknown",
        };
        let non_info = row
            .findings
            .iter()
            .filter(|f| f.severity != StorageSeverity::Info)
            .count();
        let findings_cell = if non_info == 0 {
            Cell::new(row.findings.len().to_string()).fg(Color::Green)
        } else {
            Cell::new(row.findings.len().to_string()).fg(Color::Yellow)
        };
        table.add_row(vec![
            Cell::new(if b.account.is_empty() {
                "-"
            } else {
                b.account.as_str()
            }),
            Cell::new(&b.name),
            Cell::new(&b.location),
            pap_cell,
            Cell::new(versioning),
            Cell::new(enc),
            findings_cell,
        ]);
    }
    println!("{table}");
}

fn render_s3_buckets_csv(rows: &[S3BucketRow]) {
    println!("account,bucket,location,pap,versioning,encryption,findings,created_at");
    for row in rows {
        let b = &row.bucket;
        let versioning = b
            .posture
            .versioning_enabled
            .map(|v| v.to_string())
            .unwrap_or_default();
        let cols = [
            csv_escape(&b.account),
            csv_escape(&b.name),
            csv_escape(&b.location),
            csv_escape(b.posture.public_access_prevention.as_str()),
            csv_escape(&versioning),
            csv_escape(&b.posture.encryption_kind.label()),
            row.findings.len().to_string(),
            csv_escape(&b.created_at),
        ];
        println!("{}", cols.join(","));
    }
}

async fn collect_ec2_instances(
    client: &AwsClient,
    targets: &[kctl_cloud::ScanTarget],
) -> (Vec<ec2::Ec2Instance>, Vec<String>) {
    let mut per_target = stream::iter(targets.iter().enumerate())
        .map(|(idx, target)| async move {
            let res = ec2::list_instances(client, target).await;
            (idx, target, res)
        })
        .buffer_unordered(AWS_CLI_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;
    per_target.sort_by_key(|(idx, _, _)| *idx);
    let mut instances = Vec::new();
    let mut warnings = Vec::new();
    for (_, target, res) in per_target {
        match res {
            Ok(mut list) => instances.append(&mut list),
            Err(e) => warnings.push(format!(
                "{}/{}: {}",
                target.account,
                target.region.as_deref().unwrap_or("global"),
                e
            )),
        }
    }
    (instances, warnings)
}

async fn collect_rds_instances(
    client: &AwsClient,
    targets: &[kctl_cloud::ScanTarget],
) -> (Vec<rds::RdsInstance>, Vec<String>) {
    let mut per_target = stream::iter(targets.iter().enumerate())
        .map(|(idx, target)| async move {
            let res = rds::list_db_instances(client, target).await;
            (idx, target, res)
        })
        .buffer_unordered(AWS_CLI_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;
    per_target.sort_by_key(|(idx, _, _)| *idx);
    let mut dbs = Vec::new();
    let mut warnings = Vec::new();
    for (_, target, res) in per_target {
        match res {
            Ok(mut list) => dbs.append(&mut list),
            Err(e) => warnings.push(format!(
                "{}/{}: {}",
                target.account,
                target.region.as_deref().unwrap_or("global"),
                e
            )),
        }
    }
    (dbs, warnings)
}

fn render_view(
    spec: &kctl_cloud::ViewSpec,
    batch: &kctl_cloud::ViewDiscoveryBatch,
    json_out: bool,
) -> anyhow::Result<()> {
    if json_out {
        let items: Vec<&serde_json::Value> = batch.rows.iter().map(|r| r.raw()).collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "provider": spec.provider.id(),
                "view": spec.key,
                "count": items.len(),
                "items": items,
                "warnings": batch.warnings,
            }))?
        );
        return Ok(());
    }

    for w in &batch.warnings {
        eprintln!("warning: {w}");
    }
    let cols: Vec<_> = spec.columns.iter().filter(|c| c.default_on).collect();
    let mut table = Table::new();
    table.set_header(cols.iter().map(|c| c.title));
    for row in &batch.rows {
        table.add_row(cols.iter().map(|c| row.cell(c.key).into_owned()));
    }
    println!("{table}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kctl_cloud::ViewDiscoveryBatch;

    #[tokio::test]
    async fn aws_scope_args_build_scope_query() {
        let s = AwsScopeArgs {
            org: Some("o-123".into()),
            ou: vec!["ou-abc".into()],
            account: vec!["111122223333".into()],
            region: vec!["us-east-1".into()],
            ..AwsScopeArgs::default()
        };
        let q = s.to_query().await.unwrap();
        assert_eq!(q.provider, Some(CloudProvider::Aws));
        assert_eq!(q.roots.len(), 3);
        assert_eq!(q.regions, vec!["us-east-1"]);

        let empty = AwsScopeArgs::default();
        let q2 = empty.to_query().await.unwrap();
        assert!(q2.roots.is_empty());
    }

    #[test]
    fn render_view_handles_json_and_table() {
        let batch = ViewDiscoveryBatch {
            rows: Vec::new(),
            scanned_targets: Vec::new(),
            warnings: vec!["access denied on ou-1".into()],
        };
        render_view(&ec2::EC2_VIEW, &batch, true).unwrap();
        render_view(&ec2::EC2_VIEW, &batch, false).unwrap();
    }

    #[tokio::test]
    async fn collect_ec2_instances_fans_out_deterministically_with_partial_error() {
        use kctl_aws::{AwsCredentialProvider, AwsCredentials};
        use kctl_cloud::ScanTarget;
        use kctl_cloud::retry::RetrySchedule;
        use std::sync::Mutex;
        use std::time::{Duration, Instant};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

        struct Ec2ListResponder {
            arrivals: Arc<Mutex<Vec<Instant>>>,
        }

        impl Respond for Ec2ListResponder {
            fn respond(&self, request: &Request) -> ResponseTemplate {
                self.arrivals.lock().unwrap().push(Instant::now());
                let auth = request
                    .headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default();
                if auth.contains("/us-east-1/") {
                    ResponseTemplate::new(200)
                        .set_delay(Duration::from_millis(90))
                        .set_body_string(r#"<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><reservationSet><item><instancesSet><item><instanceId>i-east</instanceId><instanceType>t3.micro</instanceType><instanceState><name>running</name></instanceState></item></instancesSet></item></reservationSet></DescribeInstancesResponse>"#)
                } else if auth.contains("/eu-west-1/") {
                    ResponseTemplate::new(403).set_body_string(
                        r#"<Response><Errors><Error><Code>UnauthorizedOperation</Code><Message>denied</Message></Error></Errors></Response>"#,
                    )
                } else {
                    ResponseTemplate::new(200)
                        .set_delay(Duration::from_millis(5))
                        .set_body_string(r#"<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><reservationSet><item><instancesSet><item><instanceId>i-ap</instanceId><instanceType>t3.micro</instanceType><instanceState><name>running</name></instanceState></item></instancesSet></item></reservationSet></DescribeInstancesResponse>"#)
                }
            }
        }

        let server = MockServer::start().await;
        let arrivals = Arc::new(Mutex::new(Vec::new()));
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(Ec2ListResponder {
                arrivals: Arc::clone(&arrivals),
            })
            .mount(&server)
            .await;

        kctl_cloud::http_pool::ensure_crypto_provider();
        let http = reqwest::Client::new();
        let auth = Arc::new(AwsCredentialProvider::new(
            http.clone(),
            AwsAuthConfig {
                static_creds: Some(AwsCredentials {
                    access_key_id: "AKIA1111111111111111".into(),
                    secret_access_key: "secret".into(),
                    session_token: None,
                }),
                ..AwsAuthConfig::default()
            },
        ));
        let client = AwsClient::from_parts(http, auth)
            .with_retry_schedule(RetrySchedule::fast_for_tests(1))
            .with_endpoint_override("ec2", server.uri());

        let targets = vec![
            ScanTarget {
                account: "111111111111".into(),
                region: Some("us-east-1".into()),
            },
            ScanTarget {
                account: "111111111111".into(),
                region: Some("eu-west-1".into()),
            },
            ScanTarget {
                account: "111111111111".into(),
                region: Some("ap-southeast-1".into()),
            },
        ];

        let (instances, warnings) = collect_ec2_instances(&client, &targets).await;
        let ids: Vec<&str> = instances.iter().map(|i| i.instance_id.as_str()).collect();
        assert_eq!(ids, vec!["i-east", "i-ap"]);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("eu-west-1"));

        let times = arrivals.lock().unwrap();
        assert_eq!(times.len(), 3);
        assert!(
            times[2].duration_since(times[0]) < Duration::from_millis(85),
            "expected concurrent AWS CLI fan-out, spread was {:?}",
            times[2].duration_since(times[0])
        );
    }
}
