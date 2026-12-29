//! Multi-scope GCS Object Storage adapter: bounded Org/Folder/Project bucket
//! discovery with posture auditing, paginated object browsing, redacted bounded
//! previews, streaming downloads, and dry-run/apply mutation planning.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use futures::future::join_all;
use futures::stream::{self, StreamExt};
use kctl_cloud::CloudProvider;
use kctl_cloud::plan::{
    ApplyOptions, BatchMutationReport, ChangeDisposition, FieldDiff, PlannedChange, ResourceId,
    TimingStats,
};
use kctl_cloud::storage::{
    BucketHardeningSpec, FINDING_NO_CMEK, FINDING_PUBLIC_ACCESS_NOT_ENFORCED,
    FINDING_UNIFORM_ACCESS_DISABLED, FINDING_VERSIONING_DISABLED, ObjectListingPage, ObjectPreview,
    PublicAccessPrevention, StorageBucket, StorageFinding, StorageSeverity, audit_bucket_posture,
};
use kctl_core::redact::redact_text;
use kctl_core::scope::ScopeTree;
use kctl_gcp::storage as gcs;
use kctl_gcp::{GcpApiError, GcpClient};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::{Semaphore, mpsc};

use crate::adapter::{DiscoveryBatch, DiscoveryEvent, ResourceSummary};
use crate::explain::{Finding, Severity};

const DEFAULT_CONCURRENCY: usize = 12;

/// Filter knobs for multi-scope GCS bucket discovery.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StorageFilter {
    pub name_substring: Option<String>,
    pub location: Option<String>,
    pub storage_class: Option<String>,
    /// When true, retain only buckets with at least one non-Info posture finding.
    pub only_insecure: bool,
}

impl StorageFilter {
    fn matches(&self, bucket: &StorageBucket, findings: &[StorageFinding]) -> bool {
        if let Some(sub) = &self.name_substring
            && !sub.is_empty()
            && !bucket
                .name
                .to_ascii_lowercase()
                .contains(&sub.to_ascii_lowercase())
        {
            return false;
        }
        if let Some(loc) = &self.location
            && !loc.is_empty()
            && !bucket.location.eq_ignore_ascii_case(loc)
        {
            return false;
        }
        if let Some(sc) = &self.storage_class
            && !sc.is_empty()
            && !bucket.storage_class.eq_ignore_ascii_case(sc)
        {
            return false;
        }
        !self.only_insecure || findings.iter().any(|f| f.severity != StorageSeverity::Info)
    }
}

/// One discovered GCS bucket paired with its security posture findings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredBucket {
    pub bucket: StorageBucket,
    pub findings: Vec<StorageFinding>,
}

impl ResourceSummary for DiscoveredBucket {
    fn resource_id(&self) -> ResourceId {
        self.bucket.resource_id()
    }
}

impl ResourceSummary for StorageBucket {
    fn resource_id(&self) -> ResourceId {
        StorageBucket::resource_id(self)
    }
}

/// Typed GCS object/bucket mutations routed through dry-run planning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StorageMutation {
    UploadObject {
        bucket: String,
        object: String,
        local_path: PathBuf,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content_type: Option<String>,
    },
    DeleteObject {
        bucket: String,
        object: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        if_generation_match: Option<String>,
    },
    HardenBucket {
        bucket: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project: Option<String>,
        spec: BucketHardeningSpec,
    },
}

/// Computed dry-run plan pairing each [`StorageMutation`] with its [`PlannedChange`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageMutationPlan {
    pub mutations: Vec<StorageMutation>,
    pub changes: Vec<PlannedChange>,
    pub warnings: Vec<String>,
}

/// Multi-scope Google Cloud Storage adapter.
pub struct GcsStorageAdapter {
    pub client: Arc<GcpClient>,
    pub base: String,
    pub concurrency: usize,
}

impl GcsStorageAdapter {
    pub fn new(client: Arc<GcpClient>) -> Self {
        Self {
            client,
            base: gcs::storage_api_base(),
            concurrency: DEFAULT_CONCURRENCY,
        }
    }

    pub fn with_base(mut self, base: impl Into<String>) -> Self {
        self.base = base.into();
        self
    }

    pub fn with_concurrency(mut self, concurrency: usize) -> Self {
        self.concurrency = concurrency.max(1);
        self
    }

    /// Multi-scope bucket discovery across all projects in `scope`.
    ///
    /// Bounded by `self.concurrency`; per-project 403/404/API-disabled responses
    /// become non-fatal warnings and never abort sibling projects.
    pub async fn discover_buckets(
        &self,
        scope: &ScopeTree,
        filter: &StorageFilter,
        tx: Option<&mpsc::Sender<DiscoveryEvent>>,
    ) -> Result<DiscoveryBatch<DiscoveredBucket>, GcpApiError> {
        if let Some(ch) = tx {
            let _ = ch
                .send(DiscoveryEvent::ScopeResolved {
                    projects: scope.projects.len(),
                    warnings: scope.warnings.len(),
                })
                .await;
        }

        let sem = Arc::new(Semaphore::new(self.concurrency.max(1)));
        let projects: Vec<String> = scope
            .projects
            .iter()
            .map(|p| p.project_id.clone())
            .collect();

        let futs = projects.iter().map(|project_id| {
            let client = Arc::clone(&self.client);
            let base = self.base.clone();
            let sem = Arc::clone(&sem);
            let pid = project_id.clone();
            async move {
                let _permit = sem.acquire_owned().await.expect("semaphore closed");
                let res = gcs::list_buckets_detailed(&client, &base, &pid).await;
                (pid, res)
            }
        });

        let results = join_all(futs).await;

        let mut items = Vec::new();
        let mut scanned_projects = Vec::new();
        let mut warnings: Vec<String> = scope
            .warnings
            .iter()
            .map(|w| format!("{}: {}", w.scope, w.message))
            .collect();

        for (pid, res) in results {
            match res {
                Ok(rich_buckets) => {
                    scanned_projects.push(pid.clone());
                    let mut kept = 0usize;
                    for rb in rich_buckets {
                        let mut bucket = rb.into_storage_bucket();
                        if bucket.account.is_empty() {
                            bucket.account = pid.clone();
                        }
                        let findings = audit_bucket_posture(&bucket);
                        if filter.matches(&bucket, &findings) {
                            items.push(DiscoveredBucket { bucket, findings });
                            kept += 1;
                        }
                    }
                    if let Some(ch) = tx {
                        let _ = ch
                            .send(DiscoveryEvent::Chunk {
                                project: pid,
                                items: kept,
                            })
                            .await;
                    }
                }
                Err(e) if is_non_fatal_storage_error(&e) => {
                    let scope_label = format!("projects/{pid}");
                    let msg = e.message.clone();
                    warnings.push(format!("{scope_label}: {msg}"));
                    if let Some(ch) = tx {
                        let _ = ch
                            .send(DiscoveryEvent::Warning {
                                scope: scope_label,
                                message: msg,
                            })
                            .await;
                    }
                }
                Err(e) => return Err(e),
            }
        }

        items.sort_by(|a, b| {
            a.bucket
                .account
                .cmp(&b.bucket.account)
                .then_with(|| a.bucket.name.cmp(&b.bucket.name))
        });

        if let Some(ch) = tx {
            let _ = ch.send(DiscoveryEvent::Done { total: items.len() }).await;
        }

        Ok(DiscoveryBatch {
            items,
            projects: scanned_projects,
            warnings,
        })
    }

    /// Paginated folder-aware object listing.
    pub async fn list_objects_page(
        &self,
        bucket: &str,
        prefix: &str,
        page_token: Option<&str>,
        max_results: u32,
    ) -> Result<ObjectListingPage, GcpApiError> {
        gcs::list_objects_page(
            &self.client,
            &self.base,
            bucket,
            prefix,
            page_token,
            max_results,
        )
        .await
    }

    /// Bounded ranged object preview with secret redaction applied to text payloads.
    pub async fn preview_object_redacted(
        &self,
        bucket: &str,
        object: &str,
        max_bytes: u64,
    ) -> Result<ObjectPreview, GcpApiError> {
        let mut preview =
            gcs::preview_object(&self.client, &self.base, bucket, object, max_bytes).await?;
        if !preview.is_binary && !preview.bytes.is_empty() {
            let text = String::from_utf8_lossy(&preview.bytes);
            let redacted = redact_text(&text);
            preview.bytes = redacted.into_bytes();
        }
        Ok(preview)
    }

    /// True streaming download directly to a local file.
    pub async fn download_object_to_file(
        &self,
        bucket: &str,
        object: &str,
        dest: &Path,
    ) -> Result<u64, GcpApiError> {
        gcs::download_object_to_file(&self.client, &self.base, bucket, object, dest).await
    }

    /// Compute a typed dry-run [`StorageMutationPlan`] (sends ZERO write HTTP requests).
    ///
    /// - `UploadObject`: stats `local_path` asynchronously via `tokio::fs::metadata`.
    /// - `DeleteObject`: plans deletion of `gs://{bucket}/{object}`.
    /// - `HardenBucket`: reads current bucket posture so already-hardened buckets
    ///   are reported as [`ChangeDisposition::Unchanged`].
    pub async fn plan_storage_mutations(
        &self,
        mutations: &[StorageMutation],
    ) -> Result<StorageMutationPlan, GcpApiError> {
        let mut changes = Vec::with_capacity(mutations.len());
        let mut warnings = Vec::new();

        for mutation in mutations {
            match mutation {
                StorageMutation::UploadObject {
                    bucket,
                    object,
                    local_path,
                    content_type,
                } => {
                    let resource_id = ResourceId::for_provider(
                        CloudProvider::Gcp,
                        "storage",
                        "",
                        "",
                        object,
                        format!("gs://{bucket}/{object}"),
                    );
                    match tokio::fs::metadata(local_path).await {
                        Ok(meta) if meta.is_file() => {
                            let ct = content_type
                                .as_deref()
                                .unwrap_or("application/octet-stream");
                            changes.push(PlannedChange {
                                resource_id,
                                action: "storage.upload_object".to_string(),
                                disposition: ChangeDisposition::WillChange,
                                fields: vec![
                                    FieldDiff {
                                        field: "source".into(),
                                        before: "".into(),
                                        after: local_path.display().to_string(),
                                    },
                                    FieldDiff {
                                        field: "size_bytes".into(),
                                        before: "0".into(),
                                        after: meta.len().to_string(),
                                    },
                                    FieldDiff {
                                        field: "content_type".into(),
                                        before: "".into(),
                                        after: ct.to_string(),
                                    },
                                ],
                            });
                        }
                        Ok(_) => {
                            let reason = format!("{} is not a regular file", local_path.display());
                            warnings.push(format!("gs://{bucket}/{object}: {reason}"));
                            changes.push(PlannedChange {
                                resource_id,
                                action: "storage.upload_object".to_string(),
                                disposition: ChangeDisposition::NotApplicable { reason },
                                fields: vec![],
                            });
                        }
                        Err(e) => {
                            let reason = format!("cannot stat {}: {e}", local_path.display());
                            warnings.push(format!("gs://{bucket}/{object}: {reason}"));
                            changes.push(PlannedChange {
                                resource_id,
                                action: "storage.upload_object".to_string(),
                                disposition: ChangeDisposition::NotApplicable { reason },
                                fields: vec![],
                            });
                        }
                    }
                }
                StorageMutation::DeleteObject {
                    bucket,
                    object,
                    if_generation_match,
                } => {
                    let resource_id = ResourceId::for_provider(
                        CloudProvider::Gcp,
                        "storage",
                        "",
                        "",
                        object,
                        format!("gs://{bucket}/{object}"),
                    );
                    let mut fields = vec![FieldDiff {
                        field: "object".into(),
                        before: format!("gs://{bucket}/{object}"),
                        after: "<deleted>".into(),
                    }];
                    if let Some(gen_match) = if_generation_match {
                        fields.push(FieldDiff {
                            field: "if_generation_match".into(),
                            before: gen_match.clone(),
                            after: gen_match.clone(),
                        });
                    }
                    changes.push(PlannedChange {
                        resource_id,
                        action: "storage.delete_object".to_string(),
                        disposition: ChangeDisposition::WillChange,
                        fields,
                    });
                }
                StorageMutation::HardenBucket {
                    bucket,
                    project,
                    spec,
                } => {
                    let current =
                        gcs::get_bucket_detailed(&self.client, &self.base, bucket).await?;
                    let effective_project = project
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .unwrap_or(&current.project);
                    let resource_id = ResourceId::for_provider(
                        CloudProvider::Gcp,
                        "storage",
                        effective_project,
                        &current.basic.location,
                        bucket,
                        format!("gs://{bucket}"),
                    );
                    let mut diffs = Vec::new();
                    if spec.enforce_public_access_prevention
                        && current.posture.public_access_prevention
                            != PublicAccessPrevention::Enforced
                    {
                        diffs.push(FieldDiff {
                            field: "iamConfiguration.publicAccessPrevention".into(),
                            before: current.posture.public_access_prevention.to_string(),
                            after: "enforced".into(),
                        });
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
                    }
                    let disposition = if diffs.is_empty() {
                        ChangeDisposition::Unchanged
                    } else {
                        ChangeDisposition::WillChange
                    };
                    changes.push(PlannedChange {
                        resource_id,
                        action: "storage.harden_bucket".to_string(),
                        disposition,
                        fields: diffs,
                    });
                }
            }
        }

        Ok(StorageMutationPlan {
            mutations: mutations.to_vec(),
            changes,
            warnings,
        })
    }

    /// Execute (or dry-run) a [`StorageMutationPlan`].
    ///
    /// When `opts.dry_run` is true, sends ZERO write HTTP requests.
    pub async fn apply_storage_mutations(
        &self,
        plan: &StorageMutationPlan,
        opts: ApplyOptions,
    ) -> Result<BatchMutationReport, GcpApiError> {
        let start = Instant::now();
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut results = Vec::new();
        let mut warnings = plan.warnings.clone();

        if opts.dry_run {
            for ch in &plan.changes {
                let key = match ch.disposition {
                    ChangeDisposition::WillChange => "will_change",
                    ChangeDisposition::Unchanged => "unchanged",
                    ChangeDisposition::NotApplicable { .. } => "not_applicable",
                };
                *counts.entry(key.into()).or_insert(0) += 1;
                results.push(serde_json::to_value(ch).unwrap_or(Value::Null));
            }
            return Ok(BatchMutationReport {
                service: "gcp.storage".into(),
                dry_run: true,
                counts,
                results,
                warnings,
                timing: Some(TimingStats {
                    total_wall_seconds: start.elapsed().as_secs_f64(),
                    completed_count: plan.changes.len(),
                    ..TimingStats::default()
                }),
            });
        }

        let to_apply: Vec<(usize, StorageMutation, PlannedChange)> = plan
            .mutations
            .iter()
            .zip(plan.changes.iter())
            .enumerate()
            .filter(|(_, (_, ch))| ch.disposition == ChangeDisposition::WillChange)
            .map(|(i, (m, ch))| (i, m.clone(), ch.clone()))
            .collect();

        let outcomes: BTreeMap<usize, (Result<Value, GcpApiError>, f64)> = stream::iter(to_apply)
            .map(|(idx, mutation, _change)| {
                let client = Arc::clone(&self.client);
                let base = self.base.clone();
                async move {
                    let item_start = Instant::now();
                    let res = match &mutation {
                        StorageMutation::UploadObject {
                            bucket,
                            object,
                            local_path,
                            content_type,
                        } => gcs::upload_object_from_file(
                            &client,
                            &base,
                            bucket,
                            object,
                            local_path,
                            content_type.as_deref(),
                        )
                        .await
                        .map(|obj| json!({"object": obj})),
                        StorageMutation::DeleteObject {
                            bucket,
                            object,
                            if_generation_match,
                        } => gcs::delete_object(
                            &client,
                            &base,
                            bucket,
                            object,
                            if_generation_match.as_deref(),
                        )
                        .await
                        .map(|()| json!({"deleted": format!("gs://{bucket}/{object}")})),
                        StorageMutation::HardenBucket { bucket, spec, .. } => {
                            let patch = build_gcs_hardening_patch(*spec);
                            gcs::patch_bucket(&client, &base, bucket, &patch)
                                .await
                                .map(|rb| json!({"bucket": rb.basic.name, "posture": rb.posture}))
                        }
                    };
                    (idx, (res, item_start.elapsed().as_secs_f64()))
                }
            })
            .buffer_unordered(opts.concurrency.max(1))
            .collect()
            .await;

        let mut applied_count = 0usize;
        let mut durations = Vec::new();
        for (idx, change) in plan.changes.iter().enumerate() {
            if change.disposition != ChangeDisposition::WillChange {
                *counts.entry("skipped".into()).or_insert(0) += 1;
                results.push(serde_json::to_value(change).unwrap_or(Value::Null));
                continue;
            }
            match outcomes.get(&idx) {
                Some((Ok(detail), secs)) => {
                    applied_count += 1;
                    durations.push(*secs);
                    *counts.entry("applied".into()).or_insert(0) += 1;
                    results.push(json!({
                        "resource_id": change.resource_id,
                        "action": change.action,
                        "status": "applied",
                        "detail": detail,
                    }));
                }
                Some((Err(e), _)) => {
                    *counts.entry("failed".into()).or_insert(0) += 1;
                    warnings.push(format!("{}: {e}", change.resource_id.display_key()));
                    results.push(json!({
                        "resource_id": change.resource_id,
                        "action": change.action,
                        "status": "failed",
                        "error": e.to_string(),
                    }));
                }
                None => {}
            }
        }

        let min_seconds = durations.iter().copied().reduce(f64::min);
        let max_seconds = durations.iter().copied().reduce(f64::max);
        let avg_seconds = if durations.is_empty() {
            None
        } else {
            Some(durations.iter().sum::<f64>() / durations.len() as f64)
        };

        Ok(BatchMutationReport {
            service: "gcp.storage".into(),
            dry_run: false,
            counts,
            results,
            warnings,
            timing: Some(TimingStats {
                total_wall_seconds: start.elapsed().as_secs_f64(),
                completed_count: applied_count,
                min_seconds,
                avg_seconds,
                max_seconds,
            }),
        })
    }
}

fn build_gcs_hardening_patch(spec: BucketHardeningSpec) -> Value {
    let mut root = Map::new();
    let mut iam = Map::new();
    if spec.enforce_public_access_prevention {
        iam.insert(
            "publicAccessPrevention".into(),
            Value::String("enforced".into()),
        );
    }
    if spec.enable_uniform_access {
        iam.insert(
            "uniformBucketLevelAccess".into(),
            json!({ "enabled": true }),
        );
    }
    if !iam.is_empty() {
        root.insert("iamConfiguration".into(), Value::Object(iam));
    }
    if spec.enable_versioning {
        root.insert("versioning".into(), json!({ "enabled": true }));
    }
    Value::Object(root)
}

fn is_non_fatal_storage_error(err: &GcpApiError) -> bool {
    err.status == 403 || err.status == 404 || err.is_api_disabled() || err.is_permission_denied()
}

/// Convert bucket security posture findings into [`crate::explain::Finding`] entries.
pub fn explain_bucket(bucket: &StorageBucket) -> Vec<Finding> {
    audit_bucket_posture(bucket)
        .into_iter()
        .map(|f| {
            let severity = match f.severity {
                StorageSeverity::Critical => Severity::Critical,
                StorageSeverity::High => Severity::High,
                StorageSeverity::Medium => Severity::Medium,
                StorageSeverity::Low => Severity::Warning,
                StorageSeverity::Info => Severity::Info,
            };
            let code: &'static str = match f.code.as_str() {
                FINDING_PUBLIC_ACCESS_NOT_ENFORCED => FINDING_PUBLIC_ACCESS_NOT_ENFORCED,
                FINDING_UNIFORM_ACCESS_DISABLED => FINDING_UNIFORM_ACCESS_DISABLED,
                FINDING_VERSIONING_DISABLED => FINDING_VERSIONING_DISABLED,
                FINDING_NO_CMEK => FINDING_NO_CMEK,
                _ => "STORAGE_POSTURE",
            };
            Finding {
                severity,
                code,
                title: f.title,
                detail: f.detail,
                recommendation: f.recommendation,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use kctl_cloud::storage::{BucketPosture, EncryptionKind};
    use kctl_core::scope::ProjectNode;
    use kctl_gcp::TokenProvider;
    use std::sync::atomic::{AtomicU64, Ordering};
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn unique_temp_path(name: &str) -> PathBuf {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "kctl-res-storage-{}-{id}-{name}",
            std::process::id()
        ))
    }

    async fn test_adapter(base: &str) -> GcsStorageAdapter {
        let client = Arc::new(
            GcpClient::new(Arc::new(TokenProvider::static_token("demo-tok")), None)
                .await
                .unwrap(),
        );
        GcsStorageAdapter::new(client)
            .with_base(base)
            .with_concurrency(4)
    }

    fn project_node(id: &str) -> ProjectNode {
        ProjectNode {
            project_id: id.into(),
            project_number: "100".into(),
            display_name: id.into(),
            parent: None,
            ancestry_path: vec![],
            ancestry_ids: vec![],
            labels: BTreeMap::new(),
            inferred_mode: None,
        }
    }

    #[tokio::test]
    async fn discover_buckets_multi_scope_non_fatal_403_404() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/b"))
            .and(query_param("project", "demo-proj-ok"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": [{
                "name": "demo-public-bucket",
                "location": "US",
                "storageClass": "STANDARD",
                "timeCreated": "2026-01-01T00:00:00Z",
                "iamConfiguration": {
                    "publicAccessPrevention": "inherited",
                    "uniformBucketLevelAccess": {"enabled": false}
                }
            }]})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/b"))
            .and(query_param("project", "demo-proj-denied"))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "error": {"code": 403, "message": "Permission denied", "status": "PERMISSION_DENIED"}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/b"))
            .and(query_param("project", "demo-proj-missing"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "error": {"code": 404, "message": "Project not found", "status": "NOT_FOUND"}
            })))
            .mount(&server)
            .await;

        let scope = ScopeTree {
            projects: vec![
                project_node("demo-proj-ok"),
                project_node("demo-proj-denied"),
                project_node("demo-proj-missing"),
            ],
            ..ScopeTree::default()
        };

        let adapter = test_adapter(&server.uri()).await;
        let (tx, mut rx) = mpsc::channel(16);
        let batch = adapter
            .discover_buckets(&scope, &StorageFilter::default(), Some(&tx))
            .await
            .unwrap();
        drop(tx);

        assert_eq!(batch.items.len(), 1);
        assert_eq!(batch.items[0].bucket.name, "demo-public-bucket");
        assert_eq!(batch.items[0].bucket.account, "demo-proj-ok");
        assert_eq!(batch.items[0].findings.len(), 4);
        assert_eq!(batch.warnings.len(), 2);

        let mut seen_done = false;
        while let Some(ev) = rx.recv().await {
            if matches!(ev, DiscoveryEvent::Done { total: 1 }) {
                seen_done = true;
            }
        }
        assert!(seen_done);
    }

    #[tokio::test]
    async fn preview_object_redacted_masks_secrets() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/storage/v1/b/demo-b/o/env.txt"))
            .and(query_param("alt", "media"))
            .respond_with(
                ResponseTemplate::new(206)
                    .insert_header("content-type", "text/plain")
                    .insert_header("content-range", "bytes 0-60/61")
                    .set_body_string("password=supersecret123\ntoken=ya29.abcdef1234567890"),
            )
            .expect(1)
            .mount(&server)
            .await;

        let adapter = test_adapter(&server.uri()).await;
        let preview = adapter
            .preview_object_redacted("demo-b", "env.txt", 1024)
            .await
            .unwrap();
        let text = preview.utf8_preview().unwrap();
        assert!(!text.contains("supersecret123"));
        assert!(!text.contains("ya29.abcdef1234567890"));
        assert!(text.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn dry_run_sends_zero_writes_and_apply_executes_changes() {
        let server = MockServer::start().await;

        // Bucket already hardened
        Mock::given(method("GET"))
            .and(path("/storage/v1/b/demo-hardened"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": "demo-hardened",
                "location": "US",
                "storageClass": "STANDARD",
                "iamConfiguration": {
                    "publicAccessPrevention": "enforced",
                    "uniformBucketLevelAccess": {"enabled": true}
                },
                "versioning": {"enabled": true}
            })))
            .expect(1)
            .mount(&server)
            .await;

        // Bucket needing hardening
        Mock::given(method("GET"))
            .and(path("/storage/v1/b/demo-open"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": "demo-open",
                "location": "US",
                "storageClass": "STANDARD",
                "iamConfiguration": {
                    "publicAccessPrevention": "inherited",
                    "uniformBucketLevelAccess": {"enabled": false}
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let upload_path = unique_temp_path("upload.txt");
        tokio::fs::write(&upload_path, "demo-upload-bytes")
            .await
            .unwrap();

        let adapter = test_adapter(&server.uri()).await;
        let mutations = vec![
            StorageMutation::UploadObject {
                bucket: "demo-open".into(),
                object: "data/upload.txt".into(),
                local_path: upload_path.clone(),
                content_type: Some("text/plain".into()),
            },
            StorageMutation::DeleteObject {
                bucket: "demo-open".into(),
                object: "old.txt".into(),
                if_generation_match: Some("99".into()),
            },
            StorageMutation::HardenBucket {
                bucket: "demo-hardened".into(),
                project: Some("demo-proj".into()),
                spec: BucketHardeningSpec::recommended(),
            },
            StorageMutation::HardenBucket {
                bucket: "demo-open".into(),
                project: Some("demo-proj".into()),
                spec: BucketHardeningSpec::recommended(),
            },
        ];

        let plan = adapter.plan_storage_mutations(&mutations).await.unwrap();
        assert_eq!(plan.changes.len(), 4);
        assert_eq!(plan.changes[0].disposition, ChangeDisposition::WillChange);
        assert_eq!(plan.changes[1].disposition, ChangeDisposition::WillChange);
        assert_eq!(plan.changes[2].disposition, ChangeDisposition::Unchanged);
        assert_eq!(plan.changes[3].disposition, ChangeDisposition::WillChange);

        // Dry run MUST send zero write HTTP requests (no write mocks mounted yet!)
        let dry_report = adapter
            .apply_storage_mutations(
                &plan,
                ApplyOptions {
                    dry_run: true,
                    ..ApplyOptions::default()
                },
            )
            .await
            .unwrap();
        assert!(dry_report.dry_run);
        assert_eq!(dry_report.counts.get("will_change"), Some(&3));
        assert_eq!(dry_report.counts.get("unchanged"), Some(&1));

        // Mount write mocks for live apply (demo-hardened PATCH must NOT be called)
        Mock::given(method("POST"))
            .and(path("/upload/storage/v1/b/demo-open/o"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": "data/upload.txt", "size": "17", "contentType": "text/plain"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/storage/v1/b/demo-open/o/old.txt"))
            .and(query_param("ifGenerationMatch", "99"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/storage/v1/b/demo-open"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": "demo-open",
                "location": "US",
                "storageClass": "STANDARD",
                "iamConfiguration": {
                    "publicAccessPrevention": "enforced",
                    "uniformBucketLevelAccess": {"enabled": true}
                },
                "versioning": {"enabled": true}
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/storage/v1/b/demo-hardened"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let live_report = adapter
            .apply_storage_mutations(
                &plan,
                ApplyOptions {
                    dry_run: false,
                    ..ApplyOptions::default()
                },
            )
            .await
            .unwrap();
        assert!(!live_report.dry_run);
        assert_eq!(live_report.counts.get("applied"), Some(&3));
        assert_eq!(live_report.counts.get("skipped"), Some(&1));

        let _ = tokio::fs::remove_file(&upload_path).await;
    }

    #[test]
    fn explain_bucket_maps_posture_findings() {
        let bucket = StorageBucket {
            provider: CloudProvider::Gcp,
            account: "demo-proj".into(),
            name: "demo-b".into(),
            location: "US".into(),
            storage_class: "STANDARD".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            posture: BucketPosture {
                public_access_prevention: PublicAccessPrevention::Inherited,
                uniform_access: Some(false),
                versioning_enabled: Some(false),
                encryption_kind: EncryptionKind::CloudManaged,
                lifecycle_rules: 0,
                retention_locked: None,
                soft_delete_seconds: None,
            },
            labels: BTreeMap::new(),
        };
        let findings = explain_bucket(&bucket);
        assert_eq!(findings.len(), 4);
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[1].severity, Severity::Medium);
        assert_eq!(findings[2].severity, Severity::Warning);
        assert_eq!(findings[3].severity, Severity::Info);
    }
}
