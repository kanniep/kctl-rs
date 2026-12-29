//! `kctl gcp storage`: multi-scope Cloud Storage exploration, paginated object
//! browsing, bounded ranged preview, streaming download/upload, posture audit,
//! and safe dry-run mutations.
//!
//! SAFETY INVARIANTS:
//! - `buckets`, `ls`, `preview`, `cp`/`download`, and `audit` are strictly
//!   read-only and never send mutating HTTP requests.
//! - `upload`, `rm`/`delete`, and `harden` always compute a typed
//!   [`StorageMutationPlan`] first, default to dry-run (zero PUT/POST/PATCH/DELETE
//!   calls), require `--apply` (or `--yes`) to execute, refuse `--apply` under
//!   `--readonly` or `defaults.readonly`, and never prompt on non-TTY streams.
//! - `--json` emits valid machine-readable JSON on stdout (warnings/hints go to stderr).
//! - Zero blocking `std::fs` I/O: file stats and streaming transfers run via `tokio::fs`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use comfy_table::{Cell, Color, Table};
use kctl_cloud::storage::{
    BucketHardeningSpec, DEFAULT_PREVIEW_MAX_BYTES, EncryptionKind, ObjectListingPage,
    ObjectPreview, PublicAccessPrevention, StorageFinding, StorageSeverity,
};
use kctl_cloud::{CloudProvider, TimingStats};
use kctl_core::config::{
    Profile, active_profile, default_mode_map, load_config, resolve_quota_project,
};
use kctl_core::scope::{ScopeArgs, ScopeSpec, ScopeTree};
use kctl_gcp::storage as gcs;
use kctl_gcp::{GcpClient, ScopeResolver, TokenProvider};
use kctl_resources::{
    ApplyOptions, BatchMutationReport, ChangeDisposition, DiscoveredBucket, DiscoveryEvent,
    FieldDiff, GcsStorageAdapter, PlannedChange, ResourceId, StorageFilter, StorageMutation,
    StorageMutationPlan,
};
use owo_colors::OwoColorize;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

/// Cloud Storage subcommands under `kctl gcp storage`.
#[derive(Subcommand, Debug)]
pub enum StorageCommand {
    /// List Cloud Storage buckets across org/folder/project scopes with posture metadata.
    Buckets(BucketsArgs),
    /// List prefixes and objects in a bucket (paginated, folder-aware).
    Ls(LsArgs),
    /// Preview the head of an object via bounded HTTP Range (binary-safe, redacted by default).
    Preview(PreviewArgs),
    /// Stream an object directly to a local file without buffering it in RAM.
    #[command(visible_alias = "download")]
    Cp(DownloadArgs),
    /// Stream a local file to a bucket object (dry-run by default; pass --apply/--yes to execute).
    Upload(UploadArgs),
    /// Delete a bucket object (dry-run by default; pass --apply/--yes to execute).
    #[command(visible_alias = "delete")]
    Rm(DeleteArgs),
    /// Harden bucket security posture (PAP, uniform access, versioning, CMEK; dry-run by default).
    Harden(HardenArgs),
    /// Audit bucket security posture across org/folder/project scopes.
    Audit(AuditArgs),
}

/// Shared execution flags for mutating storage subcommands.
#[derive(Args, Clone, Copy, Debug, Default)]
pub struct ApplyArgs {
    /// Execute writes (alias: --yes). Without this flag mutations stay dry-run.
    #[arg(long, visible_alias = "yes")]
    pub apply: bool,
    /// Emit machine-readable JSON on stdout (warnings/hints go to stderr).
    #[arg(long)]
    pub json: bool,
}

/// Minimum posture finding severity threshold for `audit`.
#[derive(ValueEnum, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MinSeverityArg {
    #[default]
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl MinSeverityArg {
    /// Canonical lowercase label for JSON/table summaries.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Convert to domain [`StorageSeverity`] threshold.
    pub(crate) fn to_severity(self) -> StorageSeverity {
        match self {
            Self::Info => StorageSeverity::Info,
            Self::Low => StorageSeverity::Low,
            Self::Medium => StorageSeverity::Medium,
            Self::High => StorageSeverity::High,
            Self::Critical => StorageSeverity::Critical,
        }
    }

    /// Return true when `severity` is at least as severe as `self`.
    ///
    /// Note: [`StorageSeverity`] orders `Critical < High < Medium < Low < Info`.
    pub(crate) fn includes(self, severity: StorageSeverity) -> bool {
        severity <= self.to_severity()
    }
}

#[derive(Args, Clone, Debug)]
pub struct BucketsArgs {
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Case-insensitive substring filter on bucket name.
    #[arg(long, value_name = "SUBSTR")]
    pub name: Option<String>,
    /// Case-insensitive exact match filter on bucket location/region.
    #[arg(long, value_name = "LOCATION")]
    pub location: Option<String>,
    /// Case-insensitive exact match filter on default storage class.
    #[arg(long, value_name = "CLASS")]
    pub storage_class: Option<String>,
    /// Keep only buckets with at least one non-Info security posture finding.
    #[arg(long)]
    pub only_insecure: bool,
    /// Machine-readable JSON output on stdout.
    #[arg(long, conflicts_with = "csv")]
    pub json: bool,
    /// RFC-4180 CSV output on stdout.
    #[arg(long, conflicts_with = "json")]
    pub csv: bool,
}

#[derive(Args, Clone, Debug)]
pub struct LsArgs {
    /// Bucket name (optional `gs://` prefix stripped).
    #[arg(value_name = "BUCKET")]
    pub bucket: String,
    /// Object prefix / virtual folder path.
    #[arg(long, default_value = "", value_name = "PREFIX")]
    pub prefix: String,
    /// Continuation page token returned by a previous `ls` page.
    #[arg(long, value_name = "TOKEN")]
    pub page_token: Option<String>,
    /// Maximum objects/prefixes to return per page.
    #[arg(long, default_value_t = 100, value_name = "N")]
    pub max_results: u32,
    /// Machine-readable JSON output on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Clone, Debug)]
pub struct PreviewArgs {
    /// Bucket name (optional `gs://` prefix stripped).
    #[arg(value_name = "BUCKET")]
    pub bucket: String,
    /// Object name / key within the bucket.
    #[arg(value_name = "OBJECT")]
    pub object: String,
    /// Maximum bytes to fetch via HTTP Range (default: 65536).
    #[arg(long, default_value_t = DEFAULT_PREVIEW_MAX_BYTES, value_name = "BYTES")]
    pub max_bytes: u64,
    /// Write exact raw preview bytes to stdout without redaction or decoration.
    #[arg(long, conflicts_with = "json")]
    pub raw: bool,
    /// Machine-readable JSON output on stdout.
    #[arg(long, conflicts_with = "raw")]
    pub json: bool,
}

#[derive(Args, Clone, Debug)]
pub struct DownloadArgs {
    /// Bucket name (optional `gs://` prefix stripped).
    #[arg(value_name = "BUCKET")]
    pub bucket: String,
    /// Object name / key within the bucket.
    #[arg(value_name = "OBJECT")]
    pub object: String,
    /// Local destination file path.
    #[arg(value_name = "DEST")]
    pub dest: PathBuf,
    /// Machine-readable JSON output on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args, Clone, Debug)]
pub struct UploadArgs {
    /// Local source file path to stream.
    #[arg(value_name = "LOCAL_FILE")]
    pub local_file: PathBuf,
    /// Target bucket name (optional `gs://` prefix stripped).
    #[arg(value_name = "BUCKET")]
    pub bucket: String,
    /// Destination object name / key.
    #[arg(value_name = "OBJECT")]
    pub object: String,
    /// Optional MIME content type (defaults to `application/octet-stream`).
    #[arg(long, value_name = "CONTENT_TYPE")]
    pub content_type: Option<String>,
    #[command(flatten)]
    pub apply: ApplyArgs,
}

#[derive(Args, Clone, Debug)]
pub struct DeleteArgs {
    /// Bucket name (optional `gs://` prefix stripped).
    #[arg(value_name = "BUCKET")]
    pub bucket: String,
    /// Object name / key to delete.
    #[arg(value_name = "OBJECT")]
    pub object: String,
    /// Optional `ifGenerationMatch` precondition guard.
    #[arg(long, value_name = "GENERATION")]
    pub generation: Option<String>,
    #[command(flatten)]
    pub apply: ApplyArgs,
}

#[derive(Args, Clone, Debug)]
pub struct HardenArgs {
    /// Bucket name (optional `gs://` prefix stripped).
    #[arg(value_name = "BUCKET")]
    pub bucket: String,
    /// Optional owning GCP project ID for display/resource attribution.
    #[arg(short = 'p', long = "project", value_name = "PROJECT")]
    pub project: Option<String>,
    /// Enforce Public Access Prevention (`iamConfiguration.publicAccessPrevention=enforced`).
    #[arg(long)]
    pub enforce_pap: bool,
    /// Enable Uniform Bucket-Level Access.
    #[arg(long)]
    pub uniform_access: bool,
    /// Enable object versioning.
    #[arg(long)]
    pub versioning: bool,
    /// Set default CMEK KMS key resource name (`projects/.../cryptoKeys/...`).
    #[arg(long, value_name = "KMS_KEY")]
    pub kms_key: Option<String>,
    #[command(flatten)]
    pub apply: ApplyArgs,
}

#[derive(Args, Clone, Debug)]
pub struct AuditArgs {
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Case-insensitive substring filter on bucket name.
    #[arg(long, value_name = "SUBSTR")]
    pub name: Option<String>,
    /// Case-insensitive exact match filter on bucket location/region.
    #[arg(long, value_name = "LOCATION")]
    pub location: Option<String>,
    /// Case-insensitive exact match filter on default storage class.
    #[arg(long, value_name = "CLASS")]
    pub storage_class: Option<String>,
    /// Minimum finding severity to report.
    #[arg(long, value_enum, default_value_t = MinSeverityArg::Info)]
    pub min_severity: MinSeverityArg,
    /// Machine-readable JSON output on stdout.
    #[arg(long)]
    pub json: bool,
}

fn is_apply(cmd: &StorageCommand) -> bool {
    match cmd {
        StorageCommand::Upload(a) => a.apply.apply,
        StorageCommand::Rm(a) => a.apply.apply,
        StorageCommand::Harden(a) => a.apply.apply,
        StorageCommand::Buckets(_)
        | StorageCommand::Ls(_)
        | StorageCommand::Preview(_)
        | StorageCommand::Cp(_)
        | StorageCommand::Audit(_) => false,
    }
}

/// Entry point for `kctl gcp storage <subcommand>`.
pub async fn run(cmd: StorageCommand, quota_flag: Option<&str>, readonly: bool) -> Result<()> {
    if readonly && is_apply(&cmd) {
        bail!("read-only mode: refusing --apply (mutation commands are disabled by --readonly)");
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
    let base = gcs::storage_api_base();
    let adapter = GcsStorageAdapter::new(Arc::clone(&client)).with_base(base.clone());

    match cmd {
        StorageCommand::Buckets(args) => {
            run_buckets(&client, &adapter, profile.as_ref(), args).await
        }
        StorageCommand::Ls(args) => run_ls(&adapter, args).await,
        StorageCommand::Preview(args) => run_preview(&client, &base, &adapter, args).await,
        StorageCommand::Cp(args) => run_download(&adapter, args).await,
        StorageCommand::Upload(args) => run_upload(&adapter, args).await,
        StorageCommand::Rm(args) => run_delete(&adapter, args).await,
        StorageCommand::Harden(args) => run_harden(&client, &base, &adapter, args).await,
        StorageCommand::Audit(args) => run_audit(&client, &adapter, profile.as_ref(), args).await,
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

fn spawn_event_printer() -> (mpsc::Sender<DiscoveryEvent>, tokio::task::JoinHandle<()>) {
    let (tx, mut rx) = mpsc::channel::<DiscoveryEvent>(256);
    let handle = tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            if let DiscoveryEvent::Warning { scope, message } = ev {
                eprintln!("{}", format!("[warning] {scope}: {message}").yellow());
            }
        }
    });
    (tx, handle)
}

async fn finish_events(tx: mpsc::Sender<DiscoveryEvent>, handle: tokio::task::JoinHandle<()>) {
    drop(tx);
    let _ = handle.await;
}

pub(crate) fn emit_warnings(warnings: &[String]) {
    for warning in warnings {
        eprintln!("{}", format!("[warning] {warning}").yellow());
    }
}

pub(crate) fn normalize_bucket_name(raw: &str, scheme: &str) -> Result<String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix(scheme)
        .unwrap_or(trimmed)
        .trim_matches('/');
    if stripped.is_empty() || stripped.contains('/') {
        bail!("invalid bucket name '{raw}'");
    }
    Ok(stripped.to_string())
}

async fn run_buckets(
    client: &GcpClient,
    adapter: &GcsStorageAdapter,
    profile: Option<&Profile>,
    args: BucketsArgs,
) -> Result<()> {
    let (spec, tree, mut warnings) = resolve_scope(client, &args.scope, profile).await?;
    emit_warnings(&warnings);

    let filter = StorageFilter {
        name_substring: args.name,
        location: args.location,
        storage_class: args.storage_class,
        only_insecure: args.only_insecure,
    };

    let (tx, handle) = spawn_event_printer();
    let batch = adapter.discover_buckets(&tree, &filter, Some(&tx)).await?;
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
        return Ok(());
    }

    if args.csv {
        render_buckets_csv(&batch.items);
        return Ok(());
    }

    render_buckets_table(&batch.items);
    eprintln!(
        "{}",
        format!(
            "{} bucket(s) across {} project(s) — scope: {}",
            batch.items.len(),
            batch.projects.len(),
            spec.label()
        )
        .dimmed()
    );
    Ok(())
}

async fn run_ls(adapter: &GcsStorageAdapter, args: LsArgs) -> Result<()> {
    let bucket = normalize_bucket_name(&args.bucket, "gs://")?;
    let page = adapter
        .list_objects_page(
            &bucket,
            &args.prefix,
            args.page_token.as_deref(),
            args.max_results,
        )
        .await?;

    if args.json {
        let out = json!({
            "bucket": bucket,
            "prefix": args.prefix,
            "prefixes": page.prefixes,
            "objects": page.objects,
            "next_page_token": page.next_page_token,
            "truncated": page.truncated,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    render_ls_table(&page, "gs://", &bucket, "--page-token");
    Ok(())
}

async fn run_preview(
    client: &GcpClient,
    base: &str,
    adapter: &GcsStorageAdapter,
    args: PreviewArgs,
) -> Result<()> {
    let bucket = normalize_bucket_name(&args.bucket, "gs://")?;
    let object = args.object.trim_start_matches('/');
    if object.is_empty() {
        bail!("object name must not be empty");
    }

    if args.raw {
        let preview = gcs::preview_object(client, base, &bucket, object, args.max_bytes).await?;
        write_raw_preview(&preview).await?;
        return Ok(());
    }

    let preview = adapter
        .preview_object_redacted(&bucket, object, args.max_bytes)
        .await?;
    render_preview_output(&preview, "gs://", args.json)
}

async fn run_download(adapter: &GcsStorageAdapter, args: DownloadArgs) -> Result<()> {
    let bucket = normalize_bucket_name(&args.bucket, "gs://")?;
    let object = args.object.trim_start_matches('/');
    if object.is_empty() {
        bail!("object name must not be empty");
    }

    let written = adapter
        .download_object_to_file(&bucket, object, &args.dest)
        .await?;

    if args.json {
        let out = json!({
            "bucket": bucket,
            "object": object,
            "dest": args.dest.display().to_string(),
            "bytes": written,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!(
            "Downloaded gs://{bucket}/{object} -> {} ({})",
            args.dest.display(),
            format_bytes(written)
        );
    }
    Ok(())
}

async fn run_upload(adapter: &GcsStorageAdapter, args: UploadArgs) -> Result<()> {
    let bucket = normalize_bucket_name(&args.bucket, "gs://")?;
    let object = args.object.trim_start_matches('/');
    if object.is_empty() {
        bail!("object name must not be empty");
    }

    let mutation = StorageMutation::UploadObject {
        bucket,
        object: object.to_string(),
        local_path: args.local_file,
        content_type: args.content_type,
    };
    execute_storage_mutation(adapter, mutation, args.apply).await
}

async fn run_delete(adapter: &GcsStorageAdapter, args: DeleteArgs) -> Result<()> {
    let bucket = normalize_bucket_name(&args.bucket, "gs://")?;
    let object = args.object.trim_start_matches('/');
    if object.is_empty() {
        bail!("object name must not be empty");
    }

    let mutation = StorageMutation::DeleteObject {
        bucket,
        object: object.to_string(),
        if_generation_match: args.generation,
    };
    execute_storage_mutation(adapter, mutation, args.apply).await
}

fn resolve_gcs_hardening_spec(args: &HardenArgs) -> BucketHardeningSpec {
    if !args.enforce_pap && !args.uniform_access && !args.versioning && args.kms_key.is_none() {
        BucketHardeningSpec::recommended()
    } else {
        BucketHardeningSpec {
            enforce_public_access_prevention: args.enforce_pap,
            enable_uniform_access: args.uniform_access,
            enable_versioning: args.versioning,
        }
    }
}

async fn run_harden(
    client: &GcpClient,
    base: &str,
    adapter: &GcsStorageAdapter,
    args: HardenArgs,
) -> Result<()> {
    let bucket = normalize_bucket_name(&args.bucket, "gs://")?;
    let kms_key = match args.kms_key.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                bail!("--kms-key must not be empty");
            }
            Some(trimmed.to_string())
        }
        None => None,
    };

    let spec = resolve_gcs_hardening_spec(&args);

    // Without --kms-key, delegate directly to GcsStorageAdapter's typed plan/apply flow.
    if kms_key.is_none() {
        let mutation = StorageMutation::HardenBucket {
            bucket,
            project: args.project,
            spec,
        };
        return execute_storage_mutation(adapter, mutation, args.apply).await;
    }

    // With --kms-key, build an atomic combined StorageMutationPlan (PAP / UBLA / versioning / CMEK)
    // and dispatch a single PATCH /storage/v1/b/{bucket} when --apply is set.
    let kms_key = kms_key.expect("checked is_some above");
    let start = Instant::now();
    let current = gcs::get_bucket_detailed(client, base, &bucket).await?;
    let effective_project = args
        .project
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&current.project);

    let resource_id = ResourceId::for_provider(
        CloudProvider::Gcp,
        "storage",
        effective_project,
        &current.basic.location,
        &bucket,
        format!("gs://{bucket}"),
    );

    let mut diffs = Vec::new();
    let mut patch_map = serde_json::Map::new();
    let mut iam_map = serde_json::Map::new();

    if spec.enforce_public_access_prevention
        && current.posture.public_access_prevention != PublicAccessPrevention::Enforced
    {
        diffs.push(FieldDiff {
            field: "iamConfiguration.publicAccessPrevention".into(),
            before: current.posture.public_access_prevention.to_string(),
            after: "enforced".into(),
        });
        iam_map.insert("publicAccessPrevention".into(), json!("enforced"));
    }
    if spec.enable_uniform_access && current.posture.uniform_access != Some(true) {
        diffs.push(FieldDiff {
            field: "iamConfiguration.uniformBucketLevelAccess.enabled".into(),
            before: current
                .posture
                .uniform_access
                .map(|b| b.to_string())
                .unwrap_or_else(|| "unset".into()),
            after: "true".into(),
        });
        iam_map.insert(
            "uniformBucketLevelAccess".into(),
            json!({ "enabled": true }),
        );
    }
    if !iam_map.is_empty() {
        patch_map.insert("iamConfiguration".into(), Value::Object(iam_map));
    }
    if spec.enable_versioning && current.posture.versioning_enabled != Some(true) {
        diffs.push(FieldDiff {
            field: "versioning.enabled".into(),
            before: current
                .posture
                .versioning_enabled
                .map(|b| b.to_string())
                .unwrap_or_else(|| "false".into()),
            after: "true".into(),
        });
        patch_map.insert("versioning".into(), json!({ "enabled": true }));
    }

    let current_kms = match &current.posture.encryption_kind {
        EncryptionKind::CustomerManaged { key_id } => Some(key_id.as_str()),
        EncryptionKind::CloudManaged | EncryptionKind::Unknown => None,
    };
    if current_kms != Some(kms_key.as_str()) {
        diffs.push(FieldDiff {
            field: "encryption.defaultKmsKeyName".into(),
            before: current.posture.encryption_kind.label().into_owned(),
            after: kms_key.clone(),
        });
        patch_map.insert("encryption".into(), json!({ "defaultKmsKeyName": kms_key }));
    }

    let disposition = if diffs.is_empty() {
        ChangeDisposition::Unchanged
    } else {
        ChangeDisposition::WillChange
    };

    let change = PlannedChange {
        resource_id: resource_id.clone(),
        action: "storage.harden_bucket".to_string(),
        disposition: disposition.clone(),
        fields: diffs,
    };

    let plan = StorageMutationPlan {
        mutations: vec![StorageMutation::HardenBucket {
            bucket: bucket.clone(),
            project: args.project,
            spec,
        }],
        changes: vec![change.clone()],
        warnings: Vec::new(),
    };

    let dry_run = !args.apply.apply;
    if !args.apply.json {
        render_plan("Cloud Storage mutation plan", &plan.changes);
    }

    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut results = Vec::new();
    let mut warnings = Vec::new();

    if dry_run {
        let key = match disposition {
            ChangeDisposition::WillChange => "will_change",
            ChangeDisposition::Unchanged => "unchanged",
            ChangeDisposition::NotApplicable { .. } => "not_applicable",
        };
        counts.insert(key.into(), 1);
        results.push(serde_json::to_value(&change)?);
    } else if disposition != ChangeDisposition::WillChange {
        counts.insert("skipped".into(), 1);
        results.push(serde_json::to_value(&change)?);
    } else {
        match gcs::patch_bucket(client, base, &bucket, &Value::Object(patch_map)).await {
            Ok(rb) => {
                counts.insert("applied".into(), 1);
                results.push(json!({
                    "resource_id": resource_id,
                    "action": "storage.harden_bucket",
                    "status": "applied",
                    "detail": {
                        "bucket": rb.basic.name,
                        "posture": rb.posture,
                    },
                }));
            }
            Err(e) => {
                counts.insert("failed".into(), 1);
                warnings.push(format!("{}: {e}", resource_id.display_key()));
                results.push(json!({
                    "resource_id": resource_id,
                    "action": "storage.harden_bucket",
                    "status": "failed",
                    "error": e.to_string(),
                }));
            }
        }
    }

    let report = BatchMutationReport {
        service: "gcp.storage".into(),
        dry_run,
        counts,
        results,
        warnings,
        timing: Some(TimingStats {
            total_wall_seconds: start.elapsed().as_secs_f64(),
            completed_count: 1,
            ..TimingStats::default()
        }),
    };

    output_report(&report, args.apply.json)?;
    if dry_run && !args.apply.json {
        eprintln!(
            "{}",
            "dry-run complete — no writes sent. Re-run with --apply (or --yes) to execute."
                .dimmed()
        );
    }
    fail_if_any_failed(&report)
}

async fn execute_storage_mutation(
    adapter: &GcsStorageAdapter,
    mutation: StorageMutation,
    apply: ApplyArgs,
) -> Result<()> {
    let plan = adapter.plan_storage_mutations(&[mutation]).await?;
    if !apply.json {
        render_plan("Cloud Storage mutation plan", &plan.changes);
    }
    let opts = ApplyOptions {
        dry_run: !apply.apply,
        ..ApplyOptions::default()
    };
    let report = adapter.apply_storage_mutations(&plan, opts).await?;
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

async fn run_audit(
    client: &GcpClient,
    adapter: &GcsStorageAdapter,
    profile: Option<&Profile>,
    args: AuditArgs,
) -> Result<()> {
    let (spec, tree, mut warnings) = resolve_scope(client, &args.scope, profile).await?;
    emit_warnings(&warnings);

    let filter = StorageFilter {
        name_substring: args.name,
        location: args.location,
        storage_class: args.storage_class,
        only_insecure: false,
    };

    let (tx, handle) = spawn_event_printer();
    let batch = adapter.discover_buckets(&tree, &filter, Some(&tx)).await?;
    finish_events(tx, handle).await;
    warnings.extend(batch.warnings.clone());

    let mut rows: Vec<(String, String, String, StorageFinding)> = Vec::new();
    let mut buckets_with_findings = 0usize;

    for item in &batch.items {
        let matched: Vec<StorageFinding> = item
            .findings
            .iter()
            .filter(|f| args.min_severity.includes(f.severity))
            .cloned()
            .collect();
        if !matched.is_empty() {
            buckets_with_findings += 1;
            for finding in matched {
                rows.push((
                    item.bucket.account.clone(),
                    item.bucket.name.clone(),
                    item.bucket.location.clone(),
                    finding,
                ));
            }
        }
    }

    rows.sort_by(|a, b| {
        a.3.severity
            .cmp(&b.3.severity)
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.3.code.cmp(&b.3.code))
    });

    let counts = count_findings_by_severity(rows.iter().map(|r| &r.3));

    if args.json {
        let findings_json: Vec<Value> = rows
            .iter()
            .map(|(project, bucket, location, f)| {
                json!({
                    "project": project,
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
            "scope": spec.label(),
            "min_severity": args.min_severity.as_str(),
            "buckets_scanned": batch.items.len(),
            "buckets_with_findings": buckets_with_findings,
            "finding_count": findings_json.len(),
            "by_severity": counts,
            "warnings": warnings,
            "findings": findings_json,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    render_audit_table("Project", &rows);
    eprintln!(
        "{}",
        format!(
            "Audited {} bucket(s) (min severity: {}): {} finding(s) across {} bucket(s) — critical={} high={} medium={} low={} info={}",
            batch.items.len(),
            args.min_severity.as_str(),
            rows.len(),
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

// ---------------------------------------------------------------------------
// Shared rendering & formatting helpers (reused by `kctl aws s3`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, serde::Serialize)]
pub(crate) struct SeverityCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

pub(crate) fn count_findings_by_severity<'a>(
    findings: impl IntoIterator<Item = &'a StorageFinding>,
) -> SeverityCounts {
    let mut counts = SeverityCounts::default();
    for f in findings {
        match f.severity {
            StorageSeverity::Critical => counts.critical += 1,
            StorageSeverity::High => counts.high += 1,
            StorageSeverity::Medium => counts.medium += 1,
            StorageSeverity::Low => counts.low += 1,
            StorageSeverity::Info => counts.info += 1,
        }
    }
    counts
}

fn render_buckets_table(items: &[DiscoveredBucket]) {
    let mut table = Table::new();
    table.set_header(vec![
        "Project",
        "Bucket",
        "Location",
        "Class",
        "PAP",
        "Uniform",
        "Versioning",
        "Encryption",
        "Findings",
    ]);
    for item in items {
        let b = &item.bucket;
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
        let uniform = match b.posture.uniform_access {
            Some(true) => "on",
            Some(false) => "off",
            None => "-",
        };
        let versioning = match b.posture.versioning_enabled {
            Some(true) => "on",
            Some(false) => "off",
            None => "-",
        };
        let enc = if b.posture.encryption_kind.is_cmek() {
            "CMEK"
        } else {
            match b.posture.encryption_kind {
                EncryptionKind::CloudManaged => "Google",
                EncryptionKind::Unknown => "unknown",
                EncryptionKind::CustomerManaged { .. } => "CMEK",
            }
        };
        let non_info = item
            .findings
            .iter()
            .filter(|f| f.severity != StorageSeverity::Info)
            .count();
        let findings_cell = if non_info == 0 {
            Cell::new(item.findings.len().to_string()).fg(Color::Green)
        } else {
            Cell::new(item.findings.len().to_string()).fg(Color::Yellow)
        };
        table.add_row(vec![
            Cell::new(&b.account),
            Cell::new(&b.name),
            Cell::new(&b.location),
            Cell::new(&b.storage_class),
            pap_cell,
            Cell::new(uniform),
            Cell::new(versioning),
            Cell::new(enc),
            findings_cell,
        ]);
    }
    println!("{table}");
}

fn render_buckets_csv(items: &[DiscoveredBucket]) {
    println!(
        "project,bucket,location,storage_class,pap,uniform_access,versioning,encryption,findings,created_at"
    );
    for item in items {
        let b = &item.bucket;
        let uniform = b
            .posture
            .uniform_access
            .map(|v| v.to_string())
            .unwrap_or_default();
        let versioning = b
            .posture
            .versioning_enabled
            .map(|v| v.to_string())
            .unwrap_or_default();
        let row = [
            csv_escape(&b.account),
            csv_escape(&b.name),
            csv_escape(&b.location),
            csv_escape(&b.storage_class),
            csv_escape(b.posture.public_access_prevention.as_str()),
            csv_escape(&uniform),
            csv_escape(&versioning),
            csv_escape(&b.posture.encryption_kind.label()),
            item.findings.len().to_string(),
            csv_escape(&b.created_at),
        ];
        println!("{}", row.join(","));
    }
}

pub(crate) fn render_ls_table(
    page: &ObjectListingPage,
    scheme: &str,
    bucket: &str,
    token_flag: &str,
) {
    let mut table = Table::new();
    table.set_header(vec!["Type", "Size", "Updated", "Content-Type", "Name"]);
    for prefix in &page.prefixes {
        table.add_row(vec![
            Cell::new("PRE").fg(Color::Cyan),
            Cell::new("-"),
            Cell::new("-"),
            Cell::new("prefix"),
            Cell::new(prefix),
        ]);
    }
    for obj in &page.objects {
        table.add_row(vec![
            Cell::new("OBJ"),
            Cell::new(format_bytes(obj.size)),
            Cell::new(&obj.updated),
            Cell::new(if obj.content_type.is_empty() {
                "-"
            } else {
                obj.content_type.as_str()
            }),
            Cell::new(&obj.key),
        ]);
    }
    println!("{table}");
    eprintln!(
        "{}",
        format!(
            "{scheme}{bucket}: {} prefix(es), {} object(s){}",
            page.prefixes.len(),
            page.objects.len(),
            if page.truncated { " (truncated)" } else { "" }
        )
        .dimmed()
    );
    if let Some(tok) = &page.next_page_token {
        eprintln!(
            "{}",
            format!("next page available: pass {token_flag} {tok}").dimmed()
        );
    }
}

pub(crate) async fn write_raw_preview(preview: &ObjectPreview) -> Result<()> {
    let mut out = tokio::io::stdout();
    out.write_all(&preview.bytes).await?;
    out.flush().await?;
    if preview.truncated {
        let total = preview
            .total_size
            .map(format_bytes)
            .unwrap_or_else(|| "unknown".into());
        eprintln!(
            "{}",
            format!(
                "[preview truncated at {} of {total} total bytes]",
                format_bytes(preview.bytes.len() as u64)
            )
            .yellow()
        );
    }
    Ok(())
}

pub(crate) fn render_preview_output(
    preview: &ObjectPreview,
    scheme: &str,
    json_out: bool,
) -> Result<()> {
    if json_out {
        let content = if preview.is_binary {
            Value::Null
        } else {
            Value::String(preview.as_utf8_lossy())
        };
        let out = json!({
            "bucket": preview.bucket,
            "object": preview.key,
            "key": preview.key,
            "content_type": preview.content_type,
            "byte_len": preview.bytes.len(),
            "total_size": preview.total_size,
            "truncated": preview.truncated,
            "is_binary": preview.is_binary,
            "redacted": !preview.is_binary,
            "content": content,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    if preview.is_binary {
        let total = preview
            .total_size
            .map(format_bytes)
            .unwrap_or_else(|| "unknown".into());
        let ct = if preview.content_type.is_empty() {
            "application/octet-stream"
        } else {
            preview.content_type.as_str()
        };
        eprintln!(
            "{}",
            format!(
                "[warning] binary object detected ({ct}); suppressed raw binary output to protect terminal"
            )
            .yellow()
        );
        println!(
            "Binary object: {scheme}{}/{} ({ct}, {} previewed, {total} total). Use 'cp'/'download' to save locally or pass '--raw' to emit raw bytes.",
            preview.bucket,
            preview.key,
            format_bytes(preview.bytes.len() as u64)
        );
        return Ok(());
    }

    let text = preview.as_utf8_lossy();
    print!("{text}");
    if !text.ends_with('\n') && !text.is_empty() {
        println!();
    }
    if preview.truncated {
        let total = preview
            .total_size
            .map(format_bytes)
            .unwrap_or_else(|| "unknown".into());
        eprintln!(
            "{}",
            format!(
                "[preview truncated at {} of {total} total bytes]",
                format_bytes(preview.bytes.len() as u64)
            )
            .dimmed()
        );
    }
    Ok(())
}

pub(crate) fn render_audit_table(
    tenant_header: &str,
    rows: &[(String, String, String, StorageFinding)],
) {
    let mut table = Table::new();
    table.set_header(vec![
        "Severity",
        tenant_header,
        "Bucket",
        "Location",
        "Code",
        "Title",
        "Recommendation",
    ]);
    for (tenant, bucket, location, finding) in rows {
        let sev_color = match finding.severity {
            StorageSeverity::Critical => Color::Red,
            StorageSeverity::High => Color::Red,
            StorageSeverity::Medium => Color::Yellow,
            StorageSeverity::Low => Color::Cyan,
            StorageSeverity::Info => Color::DarkGrey,
        };
        table.add_row(vec![
            Cell::new(finding.severity.as_str()).fg(sev_color),
            Cell::new(tenant),
            Cell::new(bucket),
            Cell::new(location),
            Cell::new(&finding.code),
            Cell::new(&finding.title),
            Cell::new(&finding.recommendation),
        ]);
    }
    println!("{table}");
}

pub(crate) fn render_plan(title: &str, changes: &[PlannedChange]) {
    let will_change = changes
        .iter()
        .filter(|c| c.disposition == ChangeDisposition::WillChange)
        .count();
    println!(
        "{}",
        format!(
            "{title}: {will_change} change(s), {} target(s)",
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

pub(crate) fn render_report(report: &BatchMutationReport) {
    let mut table = Table::new();
    table.set_header(vec!["Resource", "Action", "Status", "Detail"]);
    for result in &report.results {
        let resource = result
            .get("resource_id")
            .and_then(|v| v.get("native_id").or_else(|| v.get("name")))
            .and_then(Value::as_str)
            .or_else(|| result.get("resource").and_then(Value::as_str))
            .unwrap_or("-");
        let action = result.get("action").and_then(Value::as_str).unwrap_or("-");
        let status = result
            .get("status")
            .and_then(Value::as_str)
            .or_else(|| {
                result.get("disposition").map(|d| {
                    if d.is_string() {
                        d.as_str().unwrap_or("-")
                    } else {
                        "not_applicable"
                    }
                })
            })
            .unwrap_or("-");
        let detail = result.get("error").and_then(Value::as_str).unwrap_or("");
        let color = match status {
            "applied" | "ok" | "success" => Color::Green,
            "failed" | "error" => Color::Red,
            _ => Color::Yellow,
        };
        table.add_row(vec![
            Cell::new(resource),
            Cell::new(action),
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

pub(crate) fn output_report(report: &BatchMutationReport, json_out: bool) -> Result<()> {
    if json_out {
        println!("{}", serde_json::to_string_pretty(report)?);
    } else {
        render_report(report);
    }
    Ok(())
}

pub(crate) fn fail_if_any_failed(report: &BatchMutationReport) -> Result<()> {
    let failed = report.counts.get("failed").copied().unwrap_or(0);
    if failed > 0 {
        bail!("{failed} mutation(s) failed");
    }
    Ok(())
}

pub(crate) fn csv_escape(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

pub(crate) fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;
    if bytes >= GIB {
        format!("{:.2} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.2} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_bucket_strips_scheme_and_slashes() {
        assert_eq!(
            normalize_bucket_name("gs://demo-bucket/", "gs://").unwrap(),
            "demo-bucket"
        );
        assert_eq!(
            normalize_bucket_name("demo-bucket", "gs://").unwrap(),
            "demo-bucket"
        );
        assert!(normalize_bucket_name("gs://demo/sub", "gs://").is_err());
        assert!(normalize_bucket_name("   ", "gs://").is_err());
    }

    #[test]
    fn min_severity_includes_higher_or_equal_only() {
        assert!(MinSeverityArg::Medium.includes(StorageSeverity::Critical));
        assert!(MinSeverityArg::Medium.includes(StorageSeverity::High));
        assert!(MinSeverityArg::Medium.includes(StorageSeverity::Medium));
        assert!(!MinSeverityArg::Medium.includes(StorageSeverity::Low));
        assert!(!MinSeverityArg::Medium.includes(StorageSeverity::Info));

        assert!(MinSeverityArg::Info.includes(StorageSeverity::Info));
        assert!(!MinSeverityArg::Critical.includes(StorageSeverity::High));
        assert!(MinSeverityArg::Critical.includes(StorageSeverity::Critical));
    }

    #[test]
    fn format_bytes_human_readable() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KiB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.00 MiB");
    }

    #[test]
    fn csv_escape_quotes_special_chars() {
        assert_eq!(csv_escape("plain"), "plain");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\"");
    }
}
