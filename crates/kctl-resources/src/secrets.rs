//! Multi-scope GCP Secret Manager discovery, hygiene audit, and typed dry-run mutation planning.
//!
//! SECURITY INVARIANT: Discovery, listing, hygiene auditing, and mutation planning are
//! strictly metadata-only and NEVER call `:access`. Secret payloads passed via
//! [`SecretMutation::AddVersion`] are redacted on `Debug`, never serialized, and
//! represented in [`FieldDiff`] solely by their SHA-256 digest and byte length.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Instant;

use futures::future::join_all;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::{Semaphore, mpsc};

use kctl_core::scope::{CaiScope, ScopeTree};
use kctl_gcp::secrets::{
    SecretPayload, SecretRecord, SecretVersionRecord, SecretVersionState, add_secret_version,
    destroy_version, disable_version, enable_version, get_secret, get_version, list_secrets,
    list_versions, patch_secret, secretmanager_api_base,
};
use kctl_gcp::{GcpApiError, GcpClient};

use crate::adapter::{DISCOVERY_CONCURRENCY, DiscoveryBatch, DiscoveryEvent, ResourceSummary};
use crate::explain::{Finding, Severity};
use crate::plan::{
    ApplyOptions, BatchMutationReport, ChangeDisposition, FieldDiff, PlannedChange, ResourceId,
    TimingStats,
};

/// Discovery output for Secret Manager resources across an Org / Folder / Project scope.
pub type SecretDiscoveryBatch = DiscoveryBatch<SecretInventoryItem>;

/// Hygiene audit thresholds for [`audit_secret_hygiene`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretAuditConfig {
    /// Maximum number of concurrently `ENABLED` versions before flagging `VersionSprawl`.
    pub max_enabled_versions: usize,
    /// Number of days before `expire_time` to flag `ExpiringSoon`.
    pub expiry_warn_days: i64,
}

impl Default for SecretAuditConfig {
    fn default() -> Self {
        Self {
            max_enabled_versions: 3,
            expiry_warn_days: 30,
        }
    }
}

/// Severity of a Secret Manager hygiene finding, ordered most-severe first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretHygieneSeverity {
    High,
    Medium,
    Low,
    Info,
}

impl From<SecretHygieneSeverity> for Severity {
    fn from(sev: SecretHygieneSeverity) -> Self {
        match sev {
            SecretHygieneSeverity::High => Severity::High,
            SecretHygieneSeverity::Medium => Severity::Medium,
            SecretHygieneSeverity::Low => Severity::Warning,
            SecretHygieneSeverity::Info => Severity::Info,
        }
    }
}

/// Classification of a Secret Manager hygiene finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretHygieneKind {
    Expired,
    NoEnabledVersions,
    VersionSprawl,
    ExpiringSoon,
    MissingRotation,
    GoogleManagedEncryption,
}

impl SecretHygieneKind {
    /// Stable diagnostic code used when bridging to [`Finding`].
    pub fn code(&self) -> &'static str {
        match self {
            Self::Expired => "SECRET_EXPIRED",
            Self::NoEnabledVersions => "SECRET_NO_ENABLED_VERSIONS",
            Self::VersionSprawl => "SECRET_VERSION_SPRAWL",
            Self::ExpiringSoon => "SECRET_EXPIRING_SOON",
            Self::MissingRotation => "SECRET_MISSING_ROTATION",
            Self::GoogleManagedEncryption => "SECRET_GOOGLE_MANAGED_ENCRYPTION",
        }
    }
}

/// One deterministic hygiene observation about a Secret Manager secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretHygieneFinding {
    pub kind: SecretHygieneKind,
    pub severity: SecretHygieneSeverity,
    pub title: String,
    pub detail: String,
    pub recommendation: String,
}

/// Metadata-only inventory entry for one discovered secret and its versions/findings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretInventoryItem {
    pub secret: SecretRecord,
    pub versions: Vec<SecretVersionRecord>,
    pub enabled_count: usize,
    pub disabled_count: usize,
    pub destroyed_count: usize,
    pub findings: Vec<SecretHygieneFinding>,
}

impl ResourceSummary for SecretInventoryItem {
    fn resource_id(&self) -> ResourceId {
        secret_resource_id(&self.secret.project, &self.secret.secret_id)
    }
}

/// Client-side filter applied during [`SecretAdapter::discover`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecretFilter {
    /// Case-insensitive substring match against `secret_id` or full resource `name`.
    pub name_contains: Option<String>,
    /// Restrict scan to one exact project ID.
    pub project: Option<String>,
    /// Required label key/value pairs (all must match).
    pub labels: BTreeMap<String, String>,
    /// Keep only secrets with at least one hygiene finding.
    pub only_with_findings: bool,
    /// Filter by encryption type: `Some(true)` = CMEK only, `Some(false)` = Google-managed only.
    pub cmek: Option<bool>,
    /// Hygiene thresholds applied to discovered secrets.
    pub audit_config: SecretAuditConfig,
}

/// Typed mutation against a Secret Manager secret or version.
///
/// Intentionally does NOT derive `Serialize`: [`SecretMutation::AddVersion`] holds
/// a [`SecretPayload`] whose `Debug` always outputs `"[REDACTED]"`.
#[derive(Debug, Clone)]
pub enum SecretMutation {
    DisableVersion {
        project: String,
        secret_id: String,
        version_id: String,
        etag: Option<String>,
    },
    EnableVersion {
        project: String,
        secret_id: String,
        version_id: String,
        etag: Option<String>,
    },
    DestroyVersion {
        project: String,
        secret_id: String,
        version_id: String,
        etag: Option<String>,
    },
    AddVersion {
        project: String,
        secret_id: String,
        payload: SecretPayload,
    },
    UpdatePolicy {
        project: String,
        secret_id: String,
        /// `None` = unchanged, `Some(None)` = clear, `Some(Some(ts))` = set RFC3339 `expireTime`.
        expire_time: Option<Option<String>>,
        /// `None` = unchanged, `Some(None)` = clear, `Some(Some(dur))` = set `rotation.rotationPeriod`.
        rotation_period: Option<Option<String>>,
        /// Label patch: `Some(v)` sets key to `v`; `None` removes key.
        labels_patch: BTreeMap<String, Option<String>>,
    },
}

/// Computed dry-run plan pairing human/JSON-safe diffs with their typed operations.
#[derive(Debug, Clone)]
pub struct SecretMutationPlan {
    pub changes: Vec<PlannedChange>,
    pub operations: Vec<SecretMutation>,
}

/// Multi-scope Secret Manager adapter (Org / Folder / Project fan-out, audit, plan/apply).
#[derive(Clone)]
pub struct SecretAdapter {
    pub client: Arc<GcpClient>,
    pub base: String,
    pub concurrency: usize,
}

impl SecretAdapter {
    /// Construct an adapter using the default/env Secret Manager endpoint and default concurrency.
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self {
            client,
            base: secretmanager_api_base(),
            concurrency: DISCOVERY_CONCURRENCY,
        }
    }

    /// Construct an adapter targeting an explicit Secret Manager base URL (e.g. wiremock).
    pub fn with_base(client: Arc<GcpClient>, base: impl Into<String>) -> Self {
        Self {
            client,
            base: base.into(),
            concurrency: DISCOVERY_CONCURRENCY,
        }
    }

    /// Override maximum concurrent project/version requests (clamped to at least 1).
    pub fn with_concurrency(mut self, concurrency: usize) -> Self {
        self.concurrency = concurrency.max(1);
        self
    }

    /// Discover Secret Manager secrets across all projects in `scope`.
    ///
    /// Strictly metadata-only: calls `list_secrets` (and optionally `list_versions`),
    /// NEVER calls `:access`. HTTP 403/404 or disabled-API responses on individual
    /// projects are recorded as non-fatal warnings so sibling projects still complete.
    pub async fn discover(
        &self,
        scope: &ScopeTree,
        filter: &SecretFilter,
        include_versions: bool,
        tx: Option<mpsc::Sender<DiscoveryEvent>>,
    ) -> Result<SecretDiscoveryBatch, GcpApiError> {
        let now = jiff::Timestamp::now().to_string();
        self.discover_at(scope, filter, include_versions, &now, tx)
            .await
    }

    /// Deterministic-clock variant of [`Self::discover`] for reproducible audits and tests.
    pub async fn discover_at(
        &self,
        scope: &ScopeTree,
        filter: &SecretFilter,
        include_versions: bool,
        now_rfc3339: &str,
        tx: Option<mpsc::Sender<DiscoveryEvent>>,
    ) -> Result<SecretDiscoveryBatch, GcpApiError> {
        let mut warnings: Vec<String> = Vec::new();
        for w in &scope.warnings {
            let msg = format!("{}: {}", w.scope, w.message);
            warnings.push(msg);
            emit_event(
                tx.as_ref(),
                DiscoveryEvent::Warning {
                    scope: w.scope.clone(),
                    message: w.message.clone(),
                },
            );
        }

        let mut project_set = BTreeSet::new();
        for p in &scope.projects {
            if !p.project_id.is_empty() {
                project_set.insert(p.project_id.clone());
            }
        }
        for root in &scope.cai_roots {
            if let CaiScope::Project(id) = root
                && !id.is_empty()
            {
                project_set.insert(id.clone());
            }
        }
        let projects: Vec<String> = project_set
            .into_iter()
            .filter(|p| filter.project.as_deref().is_none_or(|want| p == want))
            .collect();

        emit_event(
            tx.as_ref(),
            DiscoveryEvent::ScopeResolved {
                projects: projects.len(),
                warnings: warnings.len(),
            },
        );

        let sem = Arc::new(Semaphore::new(self.concurrency.max(1)));
        let now_owned = now_rfc3339.to_string();

        let project_futs = projects.iter().cloned().map(|project| {
            let client = Arc::clone(&self.client);
            let base = self.base.clone();
            let sem = Arc::clone(&sem);
            let tx = tx.clone();
            let filter = filter.clone();
            let now_owned = now_owned.clone();
            async move {
                let secrets = {
                    let _permit = Arc::clone(&sem)
                        .acquire_owned()
                        .await
                        .expect("semaphore closed");
                    list_secrets(client.as_ref(), &base, &project).await
                };

                let secrets = match secrets {
                    Ok(list) => list,
                    Err(err) if is_non_fatal_scope_error(&err) => {
                        let msg = err.to_string();
                        emit_event(
                            tx.as_ref(),
                            DiscoveryEvent::Warning {
                                scope: project.clone(),
                                message: msg.clone(),
                            },
                        );
                        return Ok((Vec::new(), vec![format!("{project}: {msg}")]));
                    }
                    Err(err) => return Err(err),
                };

                let matched: Vec<SecretRecord> = secrets
                    .into_iter()
                    .filter(|s| matches_secret_pre_filter(s, &filter))
                    .collect();

                let mut project_warnings = Vec::new();
                let mut project_items = Vec::with_capacity(matched.len());

                if include_versions {
                    let ver_futs = matched.into_iter().map(|secret| {
                        let client = Arc::clone(&client);
                        let base = base.clone();
                        let sem = Arc::clone(&sem);
                        let project = project.clone();
                        async move {
                            let _permit = sem.acquire_owned().await.expect("semaphore closed");
                            let res =
                                list_versions(client.as_ref(), &base, &project, &secret.secret_id)
                                    .await;
                            (secret, res)
                        }
                    });
                    for (secret, ver_res) in join_all(ver_futs).await {
                        let (versions, versions_checked) = match ver_res {
                            Ok(vs) => (vs, true),
                            Err(err) if is_non_fatal_scope_error(&err) => {
                                let msg = err.to_string();
                                let scope_label =
                                    format!("projects/{project}/secrets/{}", secret.secret_id);
                                emit_event(
                                    tx.as_ref(),
                                    DiscoveryEvent::Warning {
                                        scope: scope_label.clone(),
                                        message: msg.clone(),
                                    },
                                );
                                project_warnings.push(format!("{scope_label}: {msg}"));
                                (Vec::new(), false)
                            }
                            Err(err) => return Err(err),
                        };
                        let item = build_inventory_item(
                            secret,
                            versions,
                            versions_checked,
                            &now_owned,
                            &filter.audit_config,
                        );
                        if !filter.only_with_findings || !item.findings.is_empty() {
                            project_items.push(item);
                        }
                    }
                } else {
                    for secret in matched {
                        let item = build_inventory_item(
                            secret,
                            Vec::new(),
                            false,
                            &now_owned,
                            &filter.audit_config,
                        );
                        if !filter.only_with_findings || !item.findings.is_empty() {
                            project_items.push(item);
                        }
                    }
                }

                emit_event(
                    tx.as_ref(),
                    DiscoveryEvent::Chunk {
                        project,
                        items: project_items.len(),
                    },
                );
                Ok((project_items, project_warnings))
            }
        });

        let mut items = Vec::new();
        for res in join_all(project_futs).await {
            let (mut proj_items, mut proj_warnings) = res?;
            items.append(&mut proj_items);
            warnings.append(&mut proj_warnings);
        }

        items.sort_by(|a, b| {
            a.secret
                .project
                .cmp(&b.secret.project)
                .then_with(|| a.secret.secret_id.cmp(&b.secret.secret_id))
        });

        emit_event(tx.as_ref(), DiscoveryEvent::Done { total: items.len() });

        Ok(SecretDiscoveryBatch {
            items,
            projects,
            warnings,
        })
    }

    /// Compute a typed dry-run [`SecretMutationPlan`] without performing any writes.
    ///
    /// Reads current version/secret metadata concurrently (bounded by `self.concurrency`)
    /// to detect no-ops (`ChangeDisposition::Unchanged`) and invalid transitions
    /// (`ChangeDisposition::NotApplicable`). Never calls `:access`.
    pub async fn plan_secret_mutations(
        &self,
        ops: Vec<SecretMutation>,
    ) -> Result<SecretMutationPlan, GcpApiError> {
        let sem = Arc::new(Semaphore::new(self.concurrency.max(1)));
        let futs = ops.iter().map(|op| {
            let client = Arc::clone(&self.client);
            let base = self.base.clone();
            let sem = Arc::clone(&sem);
            let op = op.clone();
            async move {
                let _permit = sem.acquire_owned().await.expect("semaphore closed");
                plan_one_mutation(client.as_ref(), &base, &op).await
            }
        });

        let mut changes = Vec::with_capacity(ops.len());
        for res in join_all(futs).await {
            changes.push(res?);
        }
        Ok(SecretMutationPlan {
            changes,
            operations: ops,
        })
    }

    /// Execute a previously computed [`SecretMutationPlan`].
    ///
    /// When `opts.dry_run` is `true`, dispatches ZERO HTTP writes and returns a
    /// structured dry-run report. When `opts.dry_run` is `false`, executes only
    /// entries with `ChangeDisposition::WillChange`, bounded by `opts.concurrency`.
    pub async fn apply_secret_mutations(
        &self,
        plan: &SecretMutationPlan,
        opts: &ApplyOptions,
    ) -> Result<BatchMutationReport, GcpApiError> {
        if plan.changes.len() != plan.operations.len() {
            return Err(GcpApiError::transport(
                "SecretMutationPlan mismatch: changes and operations lengths differ",
            ));
        }

        let started = Instant::now();
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        counts.insert("total".into(), plan.changes.len());
        counts.insert(
            "will_change".into(),
            plan.changes
                .iter()
                .filter(|c| c.disposition == ChangeDisposition::WillChange)
                .count(),
        );
        counts.insert(
            "unchanged".into(),
            plan.changes
                .iter()
                .filter(|c| c.disposition == ChangeDisposition::Unchanged)
                .count(),
        );
        counts.insert(
            "not_applicable".into(),
            plan.changes
                .iter()
                .filter(|c| matches!(c.disposition, ChangeDisposition::NotApplicable { .. }))
                .count(),
        );
        counts.insert("applied".into(), 0);
        counts.insert("failed".into(), 0);

        if opts.dry_run {
            let results: Vec<Value> = plan
                .changes
                .iter()
                .map(|c| {
                    json!({
                        "resource": c.resource_id.full_name,
                        "action": c.action,
                        "disposition": c.disposition,
                        "fields": c.fields,
                        "status": "dry_run",
                    })
                })
                .collect();
            return Ok(BatchMutationReport {
                service: "secrets".into(),
                dry_run: true,
                counts,
                results,
                warnings: Vec::new(),
                timing: Some(timing_stats(started, plan.changes.len())),
            });
        }

        let sem = Arc::new(Semaphore::new(opts.concurrency.max(1)));
        let futs = plan
            .changes
            .iter()
            .zip(plan.operations.iter())
            .map(|(change, op)| {
                let client = Arc::clone(&self.client);
                let base = self.base.clone();
                let sem = Arc::clone(&sem);
                let change = change.clone();
                let op = op.clone();
                async move {
                    if change.disposition != ChangeDisposition::WillChange {
                        let status = match &change.disposition {
                            ChangeDisposition::Unchanged => "unchanged",
                            ChangeDisposition::NotApplicable { .. } => "not_applicable",
                            ChangeDisposition::WillChange => "applied",
                        };
                        let entry = json!({
                            "resource": change.resource_id.full_name,
                            "action": change.action,
                            "disposition": change.disposition,
                            "status": status,
                        });
                        return (entry, false, false, None::<String>);
                    }

                    let _permit = sem.acquire_owned().await.expect("semaphore closed");
                    match execute_one_mutation(client.as_ref(), &base, &op).await {
                        Ok(detail) => {
                            let entry = json!({
                                "resource": change.resource_id.full_name,
                                "action": change.action,
                                "status": "applied",
                                "detail": detail,
                            });
                            (entry, true, false, None)
                        }
                        Err(err) => {
                            let warn = format!("{}: {err}", change.resource_id.full_name);
                            let entry = json!({
                                "resource": change.resource_id.full_name,
                                "action": change.action,
                                "status": "failed",
                                "error": err.to_string(),
                            });
                            (entry, false, true, Some(warn))
                        }
                    }
                }
            });

        let mut results = Vec::with_capacity(plan.changes.len());
        let mut warnings = Vec::new();
        let mut applied = 0usize;
        let mut failed = 0usize;
        for (entry, ok, is_err, warn) in join_all(futs).await {
            results.push(entry);
            if ok {
                applied += 1;
            }
            if is_err {
                failed += 1;
            }
            if let Some(w) = warn {
                warnings.push(w);
            }
        }
        counts.insert("applied".into(), applied);
        counts.insert("failed".into(), failed);

        Ok(BatchMutationReport {
            service: "secrets".into(),
            dry_run: false,
            counts,
            results,
            warnings,
            timing: Some(timing_stats(started, applied)),
        })
    }
}

// ---------------------------------------------------------------------------
// Pure hygiene audit & explainer bridge
// ---------------------------------------------------------------------------

/// Evaluate deterministic Secret Manager hygiene rules against metadata.
///
/// Pass `versions = Some(slice)` when versions were fetched/checked (enables
/// `VersionSprawl` and `NoEnabledVersions`), or `None` when only secret-level
/// metadata was fetched.
pub fn audit_secret_hygiene(
    secret: &SecretRecord,
    versions: Option<&[SecretVersionRecord]>,
    now_rfc3339: &str,
    cfg: &SecretAuditConfig,
) -> Vec<SecretHygieneFinding> {
    let mut findings = Vec::new();

    if let Some(vs) = versions {
        let enabled_count = vs
            .iter()
            .filter(|v| v.state == SecretVersionState::Enabled)
            .count();

        if enabled_count == 0 {
            findings.push(SecretHygieneFinding {
                kind: SecretHygieneKind::NoEnabledVersions,
                severity: SecretHygieneSeverity::High,
                title: "Secret has no enabled versions".into(),
                detail: format!(
                    "Secret {} in project {} has {} version(s) total and 0 ENABLED versions.",
                    secret.secret_id,
                    secret.project,
                    vs.len()
                ),
                recommendation:
                    "Add or enable a valid secret version, or retire the unused secret.".into(),
            });
        } else if enabled_count > cfg.max_enabled_versions {
            findings.push(SecretHygieneFinding {
                kind: SecretHygieneKind::VersionSprawl,
                severity: SecretHygieneSeverity::Medium,
                title: "Excessive enabled secret versions".into(),
                detail: format!(
                    "Secret {} has {} ENABLED versions (threshold: {}).",
                    secret.secret_id, enabled_count, cfg.max_enabled_versions
                ),
                recommendation:
                    "Disable or destroy superseded versions after confirming consumers have rolled over."
                        .into(),
            });
        }
    }

    if let Some(expire_str) = secret.expire_time.as_deref()
        && let (Ok(expire_ts), Ok(now_ts)) = (
            expire_str.parse::<jiff::Timestamp>(),
            now_rfc3339.parse::<jiff::Timestamp>(),
        )
    {
        if expire_ts < now_ts {
            findings.push(SecretHygieneFinding {
                kind: SecretHygieneKind::Expired,
                severity: SecretHygieneSeverity::High,
                title: "Secret has expired".into(),
                detail: format!(
                    "Secret {} expired at {} (now: {}).",
                    secret.secret_id, expire_str, now_rfc3339
                ),
                recommendation:
                    "Rotate credentials and update or clear expireTime if this secret is still active."
                        .into(),
            });
        } else if cfg.expiry_warn_days >= 0 {
            let warn_secs = cfg.expiry_warn_days.saturating_mul(86_400);
            let remaining_secs = expire_ts.as_second().saturating_sub(now_ts.as_second());
            if remaining_secs <= warn_secs {
                let remaining_days = remaining_secs / 86_400;
                findings.push(SecretHygieneFinding {
                    kind: SecretHygieneKind::ExpiringSoon,
                    severity: SecretHygieneSeverity::Medium,
                    title: "Secret expires soon".into(),
                    detail: format!(
                        "Secret {} expires at {} (~{} day(s) remaining; warning window: {} day(s)).",
                        secret.secret_id, expire_str, remaining_days, cfg.expiry_warn_days
                    ),
                    recommendation:
                        "Schedule secret rotation and extend expireTime before workloads lose access."
                            .into(),
                });
            }
        }
    }

    if secret.rotation_period.is_none() && secret.expire_time.is_none() {
        findings.push(SecretHygieneFinding {
            kind: SecretHygieneKind::MissingRotation,
            severity: SecretHygieneSeverity::Low,
            title: "No rotation or expiration policy configured".into(),
            detail: format!(
                "Secret {} has neither a rotationPeriod nor an expireTime set.",
                secret.secret_id
            ),
            recommendation:
                "Configure a rotation schedule (rotationPeriod + Pub/Sub topic) or an explicit expireTime."
                    .into(),
        });
    }

    if secret.cmek_keys.is_empty() {
        findings.push(SecretHygieneFinding {
            kind: SecretHygieneKind::GoogleManagedEncryption,
            severity: SecretHygieneSeverity::Info,
            title: "Google-managed encryption key".into(),
            detail: format!(
                "Secret {} uses Google-managed encryption rather than CMEK (replication: {}).",
                secret.secret_id, secret.replication_summary
            ),
            recommendation:
                "Consider migrating high-sensitivity secrets to Cloud KMS CMEK if required by compliance."
                    .into(),
        });
    }

    findings.sort_by_key(|f| (f.severity, f.kind));
    findings
}

/// Bridge Secret Manager hygiene findings into [`crate::explain::Finding`].
pub fn explain_secret(item: &SecretInventoryItem) -> Vec<Finding> {
    let mut out: Vec<Finding> = item
        .findings
        .iter()
        .map(|f| Finding {
            severity: f.severity.into(),
            code: f.kind.code(),
            title: f.title.clone(),
            detail: f.detail.clone(),
            recommendation: f.recommendation.clone(),
        })
        .collect();
    out.sort_by_key(|f| f.severity);
    out
}

/// Format a non-sensitive payload fingerprint showing ONLY SHA-256 digest and byte length.
pub fn payload_fingerprint(payload: &SecretPayload) -> String {
    format!("sha256:{} ({} bytes)", payload.sha256_hex(), payload.len())
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn build_inventory_item(
    secret: SecretRecord,
    versions: Vec<SecretVersionRecord>,
    versions_checked: bool,
    now_rfc3339: &str,
    audit_config: &SecretAuditConfig,
) -> SecretInventoryItem {
    let enabled_count = versions
        .iter()
        .filter(|v| v.state == SecretVersionState::Enabled)
        .count();
    let disabled_count = versions
        .iter()
        .filter(|v| v.state == SecretVersionState::Disabled)
        .count();
    let destroyed_count = versions
        .iter()
        .filter(|v| v.state == SecretVersionState::Destroyed)
        .count();
    let checked_slice = if versions_checked {
        Some(versions.as_slice())
    } else {
        None
    };
    let findings = audit_secret_hygiene(&secret, checked_slice, now_rfc3339, audit_config);
    SecretInventoryItem {
        secret,
        versions,
        enabled_count,
        disabled_count,
        destroyed_count,
        findings,
    }
}

fn matches_secret_pre_filter(secret: &SecretRecord, filter: &SecretFilter) -> bool {
    if let Some(substr) = filter
        .name_contains
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let needle = substr.to_ascii_lowercase();
        let matches_id = secret.secret_id.to_ascii_lowercase().contains(&needle);
        let matches_name = secret.name.to_ascii_lowercase().contains(&needle);
        if !matches_id && !matches_name {
            return false;
        }
    }
    if let Some(want_cmek) = filter.cmek {
        let has_cmek = !secret.cmek_keys.is_empty();
        if has_cmek != want_cmek {
            return false;
        }
    }
    for (k, v) in &filter.labels {
        if secret.labels.get(k).map(String::as_str) != Some(v.as_str()) {
            return false;
        }
    }
    true
}

fn is_non_fatal_scope_error(err: &GcpApiError) -> bool {
    err.status == 403 || err.status == 404 || err.is_api_disabled() || err.is_permission_denied()
}

fn emit_event(tx: Option<&mpsc::Sender<DiscoveryEvent>>, ev: DiscoveryEvent) {
    if let Some(tx) = tx {
        let _ = tx.try_send(ev);
    }
}

fn secret_resource_id(project: &str, secret_id: &str) -> ResourceId {
    ResourceId {
        provider: None,
        service: "secrets".into(),
        project: project.to_string(),
        location: String::new(),
        name: secret_id.to_string(),
        full_name: format!("projects/{project}/secrets/{secret_id}"),
    }
}

fn version_resource_id(project: &str, secret_id: &str, version_id: &str) -> ResourceId {
    ResourceId {
        provider: None,
        service: "secrets".into(),
        project: project.to_string(),
        location: String::new(),
        name: format!("{secret_id}/versions/{version_id}"),
        full_name: format!("projects/{project}/secrets/{secret_id}/versions/{version_id}"),
    }
}

async fn plan_one_mutation(
    client: &GcpClient,
    base: &str,
    op: &SecretMutation,
) -> Result<PlannedChange, GcpApiError> {
    match op {
        SecretMutation::DisableVersion {
            project,
            secret_id,
            version_id,
            ..
        } => {
            let resource_id = version_resource_id(project, secret_id, version_id);
            match get_version(client, base, project, secret_id, version_id).await {
                Ok(ver) => {
                    let (disposition, fields) = match ver.state {
                        SecretVersionState::Enabled => (
                            ChangeDisposition::WillChange,
                            vec![FieldDiff {
                                field: "state".into(),
                                before: "ENABLED".into(),
                                after: "DISABLED".into(),
                            }],
                        ),
                        SecretVersionState::Disabled => (ChangeDisposition::Unchanged, Vec::new()),
                        SecretVersionState::Destroyed => (
                            ChangeDisposition::NotApplicable {
                                reason: "version is already DESTROYED and cannot be disabled"
                                    .into(),
                            },
                            Vec::new(),
                        ),
                        SecretVersionState::Unknown => (
                            ChangeDisposition::NotApplicable {
                                reason: "version state is UNKNOWN".into(),
                            },
                            Vec::new(),
                        ),
                    };
                    Ok(PlannedChange {
                        resource_id,
                        action: "disable_version".into(),
                        disposition,
                        fields,
                    })
                }
                Err(err) if is_non_fatal_scope_error(&err) => Ok(PlannedChange {
                    resource_id,
                    action: "disable_version".into(),
                    disposition: ChangeDisposition::NotApplicable {
                        reason: err.to_string(),
                    },
                    fields: Vec::new(),
                }),
                Err(err) => Err(err),
            }
        }
        SecretMutation::EnableVersion {
            project,
            secret_id,
            version_id,
            ..
        } => {
            let resource_id = version_resource_id(project, secret_id, version_id);
            match get_version(client, base, project, secret_id, version_id).await {
                Ok(ver) => {
                    let (disposition, fields) = match ver.state {
                        SecretVersionState::Disabled => (
                            ChangeDisposition::WillChange,
                            vec![FieldDiff {
                                field: "state".into(),
                                before: "DISABLED".into(),
                                after: "ENABLED".into(),
                            }],
                        ),
                        SecretVersionState::Enabled => (ChangeDisposition::Unchanged, Vec::new()),
                        SecretVersionState::Destroyed => (
                            ChangeDisposition::NotApplicable {
                                reason: "version is DESTROYED and cannot be re-enabled".into(),
                            },
                            Vec::new(),
                        ),
                        SecretVersionState::Unknown => (
                            ChangeDisposition::NotApplicable {
                                reason: "version state is UNKNOWN".into(),
                            },
                            Vec::new(),
                        ),
                    };
                    Ok(PlannedChange {
                        resource_id,
                        action: "enable_version".into(),
                        disposition,
                        fields,
                    })
                }
                Err(err) if is_non_fatal_scope_error(&err) => Ok(PlannedChange {
                    resource_id,
                    action: "enable_version".into(),
                    disposition: ChangeDisposition::NotApplicable {
                        reason: err.to_string(),
                    },
                    fields: Vec::new(),
                }),
                Err(err) => Err(err),
            }
        }
        SecretMutation::DestroyVersion {
            project,
            secret_id,
            version_id,
            ..
        } => {
            let resource_id = version_resource_id(project, secret_id, version_id);
            match get_version(client, base, project, secret_id, version_id).await {
                Ok(ver) => {
                    let (disposition, fields) = match ver.state {
                        SecretVersionState::Enabled | SecretVersionState::Disabled => (
                            ChangeDisposition::WillChange,
                            vec![FieldDiff {
                                field: "state".into(),
                                before: ver.state.as_str().into(),
                                after: "DESTROYED".into(),
                            }],
                        ),
                        SecretVersionState::Destroyed => (ChangeDisposition::Unchanged, Vec::new()),
                        SecretVersionState::Unknown => (
                            ChangeDisposition::NotApplicable {
                                reason: "version state is UNKNOWN".into(),
                            },
                            Vec::new(),
                        ),
                    };
                    Ok(PlannedChange {
                        resource_id,
                        action: "destroy_version".into(),
                        disposition,
                        fields,
                    })
                }
                Err(err) if is_non_fatal_scope_error(&err) => Ok(PlannedChange {
                    resource_id,
                    action: "destroy_version".into(),
                    disposition: ChangeDisposition::NotApplicable {
                        reason: err.to_string(),
                    },
                    fields: Vec::new(),
                }),
                Err(err) => Err(err),
            }
        }
        SecretMutation::AddVersion {
            project,
            secret_id,
            payload,
        } => {
            let resource_id = secret_resource_id(project, secret_id);
            match get_secret(client, base, project, secret_id).await {
                Ok(_) => Ok(PlannedChange {
                    resource_id,
                    action: "add_version".into(),
                    disposition: ChangeDisposition::WillChange,
                    fields: vec![FieldDiff {
                        field: "payload".into(),
                        before: "(new version)".into(),
                        // SECURITY: ONLY SHA-256 fingerprint + byte length; NEVER plaintext.
                        after: payload_fingerprint(payload),
                    }],
                }),
                Err(err) if is_non_fatal_scope_error(&err) => Ok(PlannedChange {
                    resource_id,
                    action: "add_version".into(),
                    disposition: ChangeDisposition::NotApplicable {
                        reason: err.to_string(),
                    },
                    fields: Vec::new(),
                }),
                Err(err) => Err(err),
            }
        }
        SecretMutation::UpdatePolicy {
            project,
            secret_id,
            expire_time,
            rotation_period,
            labels_patch,
        } => {
            let resource_id = secret_resource_id(project, secret_id);
            match get_secret(client, base, project, secret_id).await {
                Ok(current) => {
                    let mut fields = Vec::new();
                    if let Some(desired) = expire_time
                        && desired.as_deref() != current.expire_time.as_deref()
                    {
                        fields.push(FieldDiff {
                            field: "expire_time".into(),
                            before: current
                                .expire_time
                                .clone()
                                .unwrap_or_else(|| "(none)".into()),
                            after: desired.clone().unwrap_or_else(|| "(none)".into()),
                        });
                    }
                    if let Some(desired) = rotation_period
                        && desired.as_deref() != current.rotation_period.as_deref()
                    {
                        fields.push(FieldDiff {
                            field: "rotation_period".into(),
                            before: current
                                .rotation_period
                                .clone()
                                .unwrap_or_else(|| "(none)".into()),
                            after: desired.clone().unwrap_or_else(|| "(none)".into()),
                        });
                    }
                    for (k, desired_val) in labels_patch {
                        let current_val = current.labels.get(k).map(String::as_str);
                        if desired_val.as_deref() != current_val {
                            fields.push(FieldDiff {
                                field: format!("labels.{k}"),
                                before: current_val.unwrap_or("(none)").into(),
                                after: desired_val.as_deref().unwrap_or("(removed)").into(),
                            });
                        }
                    }
                    let disposition = if fields.is_empty() {
                        ChangeDisposition::Unchanged
                    } else {
                        ChangeDisposition::WillChange
                    };
                    Ok(PlannedChange {
                        resource_id,
                        action: "update_policy".into(),
                        disposition,
                        fields,
                    })
                }
                Err(err) if is_non_fatal_scope_error(&err) => Ok(PlannedChange {
                    resource_id,
                    action: "update_policy".into(),
                    disposition: ChangeDisposition::NotApplicable {
                        reason: err.to_string(),
                    },
                    fields: Vec::new(),
                }),
                Err(err) => Err(err),
            }
        }
    }
}

async fn execute_one_mutation(
    client: &GcpClient,
    base: &str,
    op: &SecretMutation,
) -> Result<Value, GcpApiError> {
    match op {
        SecretMutation::DisableVersion {
            project,
            secret_id,
            version_id,
            etag,
        } => {
            let ver = disable_version(
                client,
                base,
                project,
                secret_id,
                version_id,
                etag.as_deref(),
            )
            .await?;
            Ok(json!({ "version": ver.name, "state": ver.state }))
        }
        SecretMutation::EnableVersion {
            project,
            secret_id,
            version_id,
            etag,
        } => {
            let ver = enable_version(
                client,
                base,
                project,
                secret_id,
                version_id,
                etag.as_deref(),
            )
            .await?;
            Ok(json!({ "version": ver.name, "state": ver.state }))
        }
        SecretMutation::DestroyVersion {
            project,
            secret_id,
            version_id,
            etag,
        } => {
            let ver = destroy_version(
                client,
                base,
                project,
                secret_id,
                version_id,
                etag.as_deref(),
            )
            .await?;
            Ok(json!({ "version": ver.name, "state": ver.state }))
        }
        SecretMutation::AddVersion {
            project,
            secret_id,
            payload,
        } => {
            let ver =
                add_secret_version(client, base, project, secret_id, payload.as_bytes()).await?;
            Ok(json!({
                "version": ver.name,
                "version_id": ver.version_id,
                "state": ver.state,
                "payload_fingerprint": payload_fingerprint(payload),
            }))
        }
        SecretMutation::UpdatePolicy {
            project,
            secret_id,
            expire_time,
            rotation_period,
            labels_patch,
        } => {
            let mut mask_fields: Vec<&str> = Vec::new();
            let mut body = Map::new();

            if let Some(desired_exp) = expire_time {
                mask_fields.push("expire_time");
                if let Some(ts) = desired_exp {
                    body.insert("expireTime".into(), json!(ts));
                }
            }
            if let Some(desired_rot) = rotation_period {
                mask_fields.push("rotation.rotation_period");
                if let Some(period) = desired_rot {
                    body.insert("rotation".into(), json!({ "rotationPeriod": period }));
                }
            }
            if !labels_patch.is_empty() {
                let current = get_secret(client, base, project, secret_id).await?;
                let mut merged = current.labels;
                for (k, v) in labels_patch {
                    match v {
                        Some(val) => {
                            merged.insert(k.clone(), val.clone());
                        }
                        None => {
                            merged.remove(k);
                        }
                    }
                }
                mask_fields.push("labels");
                body.insert("labels".into(), json!(merged));
            }

            let update_mask = mask_fields.join(",");
            let updated = patch_secret(
                client,
                base,
                project,
                secret_id,
                &update_mask,
                &Value::Object(body),
            )
            .await?;
            Ok(json!({
                "secret": updated.name,
                "update_mask": update_mask,
                "expire_time": updated.expire_time,
                "rotation_period": updated.rotation_period,
                "labels": updated.labels,
            }))
        }
    }
}

fn timing_stats(started: Instant, completed_count: usize) -> TimingStats {
    let wall = started.elapsed().as_secs_f64();
    let avg = if completed_count > 0 {
        Some(wall / completed_count as f64)
    } else {
        None
    };
    TimingStats {
        total_wall_seconds: wall,
        completed_count,
        min_seconds: avg,
        avg_seconds: avg,
        max_seconds: avg,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_secret() -> SecretRecord {
        SecretRecord {
            name: "projects/demo-proj/secrets/demo-api-key".into(),
            project: "demo-proj".into(),
            secret_id: "demo-api-key".into(),
            create_time: Some("2026-01-01T00:00:00Z".into()),
            labels: BTreeMap::from([("env".into(), "prod".into())]),
            replication_summary: "automatic (CMEK)".into(),
            cmek_keys: vec![
                "projects/demo-kms/locations/global/keyRings/demo-kr/cryptoKeys/demo-k1".into(),
            ],
            expire_time: Some("2026-12-31T00:00:00Z".into()),
            ttl: None,
            rotation_period: Some("2592000s".into()),
            next_rotation_time: Some("2026-07-01T00:00:00Z".into()),
            etag: Some("\"e1\"".into()),
            version_aliases: BTreeMap::new(),
        }
    }

    fn version(id: &str, state: SecretVersionState) -> SecretVersionRecord {
        SecretVersionRecord {
            name: format!("projects/demo-proj/secrets/demo-api-key/versions/{id}"),
            version_id: id.into(),
            state,
            create_time: Some("2026-01-01T00:00:00Z".into()),
            destroy_time: None,
            scheduled_destroy_time: None,
            etag: None,
            replication_status: Some("automatic".into()),
        }
    }

    #[test]
    fn audit_all_six_hygiene_rules_and_explain_bridge() {
        let cfg = SecretAuditConfig::default(); // max_enabled=3, warn_days=30
        let now = "2026-06-01T00:00:00Z";

        // 1. Clean secret (CMEK, rotation, far expiry, 1 enabled version) => 0 findings.
        let clean = sample_secret();
        let one_enabled = vec![version("1", SecretVersionState::Enabled)];
        assert!(audit_secret_hygiene(&clean, Some(&one_enabled), now, &cfg).is_empty());

        // 2. VersionSprawl (>3 enabled versions) => Medium.
        let sprawl_versions = vec![
            version("1", SecretVersionState::Enabled),
            version("2", SecretVersionState::Enabled),
            version("3", SecretVersionState::Enabled),
            version("4", SecretVersionState::Enabled),
        ];
        let sprawl = audit_secret_hygiene(&clean, Some(&sprawl_versions), now, &cfg);
        assert_eq!(sprawl.len(), 1);
        assert_eq!(sprawl[0].kind, SecretHygieneKind::VersionSprawl);
        assert_eq!(sprawl[0].severity, SecretHygieneSeverity::Medium);

        // 3. Expired (expire_time < now) => High.
        let mut expired = sample_secret();
        expired.expire_time = Some("2026-05-01T00:00:00Z".into());
        let f = audit_secret_hygiene(&expired, Some(&one_enabled), now, &cfg);
        assert!(
            f.iter().any(|x| x.kind == SecretHygieneKind::Expired
                && x.severity == SecretHygieneSeverity::High)
        );
        assert!(!f.iter().any(|x| x.kind == SecretHygieneKind::ExpiringSoon));

        // 4. ExpiringSoon (within 30 days) => Medium.
        let mut soon = sample_secret();
        soon.expire_time = Some("2026-06-15T00:00:00Z".into());
        let f = audit_secret_hygiene(&soon, Some(&one_enabled), now, &cfg);
        assert!(f.iter().any(|x| {
            x.kind == SecretHygieneKind::ExpiringSoon && x.severity == SecretHygieneSeverity::Medium
        }));

        // 5. NoEnabledVersions (all disabled/destroyed or checked empty) => High.
        let disabled_only = vec![
            version("1", SecretVersionState::Disabled),
            version("2", SecretVersionState::Destroyed),
        ];
        let f = audit_secret_hygiene(&clean, Some(&disabled_only), now, &cfg);
        assert!(f.iter().any(|x| {
            x.kind == SecretHygieneKind::NoEnabledVersions
                && x.severity == SecretHygieneSeverity::High
        }));
        let f_empty_checked = audit_secret_hygiene(&clean, Some(&[]), now, &cfg);
        assert!(
            f_empty_checked
                .iter()
                .any(|x| x.kind == SecretHygieneKind::NoEnabledVersions)
        );
        // Unchecked versions (None) must NOT emit NoEnabledVersions.
        let f_unchecked = audit_secret_hygiene(&clean, None, now, &cfg);
        assert!(
            !f_unchecked
                .iter()
                .any(|x| x.kind == SecretHygieneKind::NoEnabledVersions)
        );

        // 6. MissingRotation (Low) + GoogleManagedEncryption (Info).
        let mut bare = sample_secret();
        bare.rotation_period = None;
        bare.expire_time = None;
        bare.cmek_keys.clear();
        bare.replication_summary = "automatic".into();
        let f = audit_secret_hygiene(&bare, Some(&one_enabled), now, &cfg);
        assert!(f.iter().any(|x| {
            x.kind == SecretHygieneKind::MissingRotation && x.severity == SecretHygieneSeverity::Low
        }));
        assert!(f.iter().any(|x| {
            x.kind == SecretHygieneKind::GoogleManagedEncryption
                && x.severity == SecretHygieneSeverity::Info
        }));

        // Bridge into explain::Finding preserves order and codes.
        let item = SecretInventoryItem {
            secret: bare,
            versions: disabled_only,
            enabled_count: 0,
            disabled_count: 1,
            destroyed_count: 1,
            findings: audit_secret_hygiene(
                &SecretRecord {
                    rotation_period: None,
                    expire_time: None,
                    cmek_keys: Vec::new(),
                    ..sample_secret()
                },
                Some(&[version("1", SecretVersionState::Disabled)]),
                now,
                &cfg,
            ),
        };
        let explained = explain_secret(&item);
        assert_eq!(explained.len(), 3);
        assert_eq!(explained[0].code, "SECRET_NO_ENABLED_VERSIONS");
        assert_eq!(explained[0].severity, Severity::High);
        assert_eq!(explained[1].code, "SECRET_MISSING_ROTATION");
        assert_eq!(explained[1].severity, Severity::Warning);
        assert_eq!(explained[2].code, "SECRET_GOOGLE_MANAGED_ENCRYPTION");
        assert_eq!(explained[2].severity, Severity::Info);
    }

    #[test]
    fn add_version_mutation_debug_and_fingerprint_never_leak_plaintext() {
        let raw = b"super-sensitive-demo-token-98765";
        let payload = SecretPayload::new(raw.to_vec());
        let expected_sha = payload.sha256_hex();

        let fp = payload_fingerprint(&payload);
        assert!(fp.contains(&format!("sha256:{expected_sha}")));
        assert!(fp.contains(&format!("({} bytes)", raw.len())));
        assert!(!fp.contains("super-sensitive"));

        let op = SecretMutation::AddVersion {
            project: "demo-proj".into(),
            secret_id: "demo-key".into(),
            payload,
        };
        let dbg = format!("{op:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("super-sensitive"));
    }
}
