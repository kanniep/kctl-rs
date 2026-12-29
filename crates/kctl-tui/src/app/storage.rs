//! Multi-scope, multi-cloud Storage (`:storage`) view state, forms, and helpers.
//!
//! Supports both GCP Cloud Storage (`GcsStorageAdapter`) and AWS S3
//! (`S3StorageAdapter`) behind a unified `UnifiedBucket` / `StorageState` model.
//!
//! Safety invariants:
//! - Browsing buckets, prefixes, object metadata, and posture is read-only.
//! - Object preview is strictly bounded to `DEFAULT_PREVIEW_MAX_BYTES` (64 KiB),
//!   binary-safe (hex dump), and sanitizes terminal control characters.
//! - All mutations (upload, delete, bucket hardening) produce a typed dry-run
//!   `Modal::Diff` before any cloud write is dispatched; object deletion requires
//!   explicit typed `apply` confirmation.

use std::collections::HashSet;

use ratatui::widgets::TableState;
use tui_input::Input;

use kctl_cloud::CloudProvider;
use kctl_cloud::storage::{
    BucketHardeningSpec, DEFAULT_PREVIEW_MAX_BYTES, EncryptionKind, ObjectListingPage,
    ObjectPreview, PublicAccessPrevention, StorageBucket, StorageFinding, StorageObject,
    StorageSeverity, audit_bucket_posture,
};

/// Active sub-tab inside the `:storage` view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StorageTab {
    #[default]
    Buckets,
    Objects,
    Posture,
}

impl StorageTab {
    pub const ALL: [Self; 3] = [Self::Buckets, Self::Objects, Self::Posture];

    pub fn label(self) -> &'static str {
        match self {
            Self::Buckets => "Buckets",
            Self::Objects => "Objects",
            Self::Posture => "Posture",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Buckets => Self::Objects,
            Self::Objects => Self::Posture,
            Self::Posture => Self::Buckets,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::Buckets => Self::Posture,
            Self::Objects => Self::Buckets,
            Self::Posture => Self::Objects,
        }
    }
}

/// Provider filter inside `:storage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StorageProviderFilter {
    #[default]
    All,
    Gcp,
    Aws,
}

impl StorageProviderFilter {
    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Gcp => "GCP",
            Self::Aws => "AWS",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::All => Self::Gcp,
            Self::Gcp => Self::Aws,
            Self::Aws => Self::All,
        }
    }

    pub fn includes(self, provider: CloudProvider) -> bool {
        match self {
            Self::All => true,
            Self::Gcp => provider == CloudProvider::Gcp,
            Self::Aws => provider == CloudProvider::Aws,
        }
    }

    pub fn includes_gcp(self) -> bool {
        matches!(self, Self::All | Self::Gcp)
    }

    pub fn includes_aws(self) -> bool {
        matches!(self, Self::All | Self::Aws)
    }
}

/// Unified multi-cloud bucket entry (GCS or AWS S3) with computed posture findings.
#[derive(Debug, Clone)]
pub struct UnifiedBucket {
    pub bucket: StorageBucket,
    pub findings: Vec<StorageFinding>,
}

impl UnifiedBucket {
    pub fn from_storage_bucket(bucket: StorageBucket) -> Self {
        let findings = audit_bucket_posture(&bucket);
        Self { bucket, findings }
    }

    /// Stable identity key across refreshes (`provider:scope:name`).
    pub fn key(&self) -> String {
        format!(
            "{}:{}:{}",
            self.bucket.provider.id(),
            self.bucket.account,
            self.bucket.name
        )
    }

    /// Scheme URI prefix (`gs://bucket` or `s3://bucket`).
    pub fn uri(&self) -> String {
        match self.bucket.provider {
            CloudProvider::Gcp => format!("gs://{}", self.bucket.name),
            CloudProvider::Aws => format!("s3://{}", self.bucket.name),
            other => format!("{}://{}", other.id(), self.bucket.name),
        }
    }

    pub fn highest_severity(&self) -> Option<StorageSeverity> {
        self.findings
            .iter()
            .map(|f| f.severity)
            .max_by_key(|s| storage_severity_rank(*s))
    }

    pub fn provider_badge(&self) -> &'static str {
        match self.bucket.provider {
            CloudProvider::Gcp => "GCS",
            CloudProvider::Aws => "S3",
            CloudProvider::Azure => "AZ",
            CloudProvider::Hwc => "OBS",
        }
    }
}

/// Rank a `StorageSeverity` for sorting/max comparisons (higher = more severe).
pub fn storage_severity_rank(s: StorageSeverity) -> u8 {
    match s {
        StorageSeverity::Info => 0,
        StorageSeverity::Low => 1,
        StorageSeverity::Medium => 2,
        StorageSeverity::High => 3,
        StorageSeverity::Critical => 4,
    }
}

pub fn storage_severity_label(s: StorageSeverity) -> &'static str {
    match s {
        StorageSeverity::Critical => "CRIT",
        StorageSeverity::High => "HIGH",
        StorageSeverity::Medium => "MED",
        StorageSeverity::Low => "LOW",
        StorageSeverity::Info => "INFO",
    }
}

/// Cycle helper for the Posture tab severity filter (`None -> Critical -> High -> Medium -> Low -> Info -> None`).
pub fn next_severity_filter(cur: Option<StorageSeverity>) -> Option<StorageSeverity> {
    match cur {
        None => Some(StorageSeverity::Critical),
        Some(StorageSeverity::Critical) => Some(StorageSeverity::High),
        Some(StorageSeverity::High) => Some(StorageSeverity::Medium),
        Some(StorageSeverity::Medium) => Some(StorageSeverity::Low),
        Some(StorageSeverity::Low) => Some(StorageSeverity::Info),
        Some(StorageSeverity::Info) => None,
    }
}

/// One row in the Objects tab: either a virtual folder (common prefix) or an object.
#[derive(Debug, Clone)]
pub enum StorageObjectEntry {
    Prefix(String),
    Object(StorageObject),
}

/// One row in the Posture tab linking a finding back to its bucket.
#[derive(Debug, Clone)]
pub struct StoragePostureRow {
    pub bucket_idx: usize,
    pub finding_idx: usize,
}

/// Docked preview drawer state inside the Objects tab (strictly bounded to 64 KiB).
#[derive(Debug, Clone, Default)]
pub struct StoragePreviewState {
    pub open: bool,
    pub loading: bool,
    pub bucket_key: String,
    pub key: String,
    pub preview: Option<ObjectPreview>,
    pub error: Option<String>,
    pub scroll: u16,
    /// When true, renders a safe 16-byte-per-row hex dump instead of text.
    /// Automatically enabled for binary previews; user may toggle with `x`.
    pub hex_mode: bool,
}

impl StoragePreviewState {
    pub fn close(&mut self) {
        self.open = false;
        self.loading = false;
        self.scroll = 0;
    }

    pub fn begin_load(&mut self, bucket_key: String, key: String) {
        self.open = true;
        self.loading = true;
        self.bucket_key = bucket_key;
        self.key = key;
        self.preview = None;
        self.error = None;
        self.scroll = 0;
        self.hex_mode = false;
    }
}

/// Payload executed when the user confirms a storage `Modal::Diff`.
#[derive(Debug, Clone)]
pub enum StorageApplyPayload {
    Gcs {
        plan: kctl_resources::storage::StorageMutationPlan,
        /// Optional GCS KMS key patches: `(project, bucket, kms_key_name)`.
        kms_patches: Vec<(String, String, String)>,
    },
    S3 {
        plan: kctl_aws::services::s3::S3MutationPlan,
    },
}

impl StorageApplyPayload {
    /// Returns true if this payload includes any destructive object delete operation.
    pub fn is_destructive(&self) -> bool {
        match self {
            Self::Gcs { plan, .. } => plan.mutations.iter().any(|op| {
                matches!(
                    op,
                    kctl_resources::storage::StorageMutation::DeleteObject { .. }
                )
            }),
            Self::S3 { plan } => plan
                .mutations
                .iter()
                .any(|op| matches!(op, kctl_aws::services::s3::S3Mutation::DeleteObject { .. })),
        }
    }
}

/// Summary returned after applying a storage mutation plan.
#[derive(Debug, Clone, Default)]
pub struct StorageApplySummary {
    pub applied: usize,
    pub skipped: usize,
    pub failed: Vec<String>,
    pub messages: Vec<String>,
}

/// Complete runtime state for the `:storage` view.
#[derive(Debug, Clone, Default)]
pub struct StorageState {
    pub tab: StorageTab,
    pub provider_filter: StorageProviderFilter,
    pub severity_filter: Option<StorageSeverity>,
    pub buckets: Vec<UnifiedBucket>,
    pub bucket_table: TableState,
    pub loading: bool,
    pub warnings: Vec<String>,
    pub error: Option<String>,

    // Objects tab state
    pub active_bucket_key: Option<String>,
    pub prefix: String,
    pub prefixes: Vec<String>,
    pub objects: Vec<StorageObject>,
    pub next_page_token: Option<String>,
    pub objects_loading: bool,
    pub objects_error: Option<String>,
    pub objects_table: TableState,
    pub selected_objects: HashSet<String>,

    // Preview drawer state
    pub preview: StoragePreviewState,

    // Posture tab state
    pub posture_table: TableState,

    // Active download indicator
    pub downloading: Option<String>,

    // Monotonic request sequence for dropping stale object/preview responses
    pub request_seq: u64,
}

impl StorageState {
    pub fn next_request_id(&mut self) -> u64 {
        self.request_seq = self.request_seq.wrapping_add(1).max(1);
        self.request_seq
    }

    pub fn active_bucket(&self) -> Option<&UnifiedBucket> {
        let key = self.active_bucket_key.as_deref()?;
        self.buckets.iter().find(|b| b.key() == key)
    }

    pub fn selected_bucket(&self, filter_text: &str) -> Option<&UnifiedBucket> {
        let idxs = self.filtered_bucket_indices(filter_text);
        let sel = self.bucket_table.selected()?;
        let &bucket_idx = idxs.get(sel)?;
        self.buckets.get(bucket_idx)
    }

    pub fn filtered_bucket_indices(&self, filter_text: &str) -> Vec<usize> {
        let q = filter_text.trim().to_lowercase();
        self.buckets
            .iter()
            .enumerate()
            .filter(|(_, b)| self.provider_filter.includes(b.bucket.provider))
            .filter(|(_, b)| {
                if q.is_empty() {
                    return true;
                }
                b.bucket.name.to_lowercase().contains(&q)
                    || b.bucket.account.to_lowercase().contains(&q)
                    || b.bucket.location.to_lowercase().contains(&q)
                    || b.bucket.storage_class.to_lowercase().contains(&q)
                    || b.provider_badge().to_lowercase().contains(&q)
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// Build the ordered list of rows for the Objects tab (prefixes first, then objects),
    /// applying the current `filter_text`.
    pub fn filtered_object_entries(&self, filter_text: &str) -> Vec<StorageObjectEntry> {
        let q = filter_text.trim().to_lowercase();
        let mut out = Vec::with_capacity(self.prefixes.len() + self.objects.len());
        for p in &self.prefixes {
            if q.is_empty() || p.to_lowercase().contains(&q) {
                out.push(StorageObjectEntry::Prefix(p.clone()));
            }
        }
        for obj in &self.objects {
            if q.is_empty()
                || obj.key.to_lowercase().contains(&q)
                || obj.content_type.to_lowercase().contains(&q)
            {
                out.push(StorageObjectEntry::Object(obj.clone()));
            }
        }
        out
    }

    pub fn selected_object_entry(&self, filter_text: &str) -> Option<StorageObjectEntry> {
        let entries = self.filtered_object_entries(filter_text);
        let sel = self.objects_table.selected()?;
        entries.into_iter().nth(sel)
    }

    /// Posture findings across all buckets matching provider, severity, and search filter,
    /// sorted from highest severity to lowest.
    pub fn filtered_posture_rows(&self, filter_text: &str) -> Vec<StoragePostureRow> {
        let q = filter_text.trim().to_lowercase();
        let mut rows = Vec::new();
        for (bucket_idx, ub) in self.buckets.iter().enumerate() {
            if !self.provider_filter.includes(ub.bucket.provider) {
                continue;
            }
            for (finding_idx, finding) in ub.findings.iter().enumerate() {
                if let Some(sev) = self.severity_filter
                    && finding.severity != sev
                {
                    continue;
                }
                if !q.is_empty()
                    && !ub.bucket.name.to_lowercase().contains(&q)
                    && !ub.bucket.account.to_lowercase().contains(&q)
                    && !finding.code.to_lowercase().contains(&q)
                    && !finding.detail.to_lowercase().contains(&q)
                    && !finding.recommendation.to_lowercase().contains(&q)
                {
                    continue;
                }
                rows.push(StoragePostureRow {
                    bucket_idx,
                    finding_idx,
                });
            }
        }
        rows.sort_by(|a, b| {
            let fa = &self.buckets[a.bucket_idx].findings[a.finding_idx];
            let fb = &self.buckets[b.bucket_idx].findings[b.finding_idx];
            storage_severity_rank(fb.severity)
                .cmp(&storage_severity_rank(fa.severity))
                .then_with(|| {
                    self.buckets[a.bucket_idx]
                        .bucket
                        .name
                        .cmp(&self.buckets[b.bucket_idx].bucket.name)
                })
                .then_with(|| fa.code.cmp(&fb.code))
        });
        rows
    }

    pub fn selected_posture_row(&self, filter_text: &str) -> Option<StoragePostureRow> {
        let rows = self.filtered_posture_rows(filter_text);
        let sel = self.posture_table.selected()?;
        rows.get(sel).cloned()
    }

    /// Posture severity counts across visible buckets: `(critical, high, medium, low)`.
    pub fn severity_counts(&self) -> (usize, usize, usize, usize) {
        let (mut c, mut h, mut m, mut l) = (0, 0, 0, 0);
        for ub in &self.buckets {
            if !self.provider_filter.includes(ub.bucket.provider) {
                continue;
            }
            for f in &ub.findings {
                match f.severity {
                    StorageSeverity::Critical => c += 1,
                    StorageSeverity::High => h += 1,
                    StorageSeverity::Medium => m += 1,
                    StorageSeverity::Low | StorageSeverity::Info => l += 1,
                }
            }
        }
        (c, h, m, l)
    }

    /// Select a bucket for object browsing and reset object/prefix pagination state.
    pub fn enter_bucket(&mut self, bucket: &UnifiedBucket) {
        self.active_bucket_key = Some(bucket.key());
        self.prefix.clear();
        self.prefixes.clear();
        self.objects.clear();
        self.next_page_token = None;
        self.objects_loading = true;
        self.objects_error = None;
        self.selected_objects.clear();
        self.objects_table.select(None);
        self.preview.close();
        self.tab = StorageTab::Objects;
    }

    /// Switch current prefix inside the active bucket and reset page buffer.
    pub fn begin_prefix(&mut self, prefix: String) {
        self.prefix = prefix;
        self.prefixes.clear();
        self.objects.clear();
        self.next_page_token = None;
        self.objects_loading = true;
        self.objects_error = None;
        self.selected_objects.clear();
        self.objects_table.select(None);
        self.preview.close();
    }

    /// Apply a loaded `ObjectListingPage`. When `append` is true, appends de-duplicated
    /// prefixes and objects while keeping the user's current selection intact.
    pub fn apply_objects_page(&mut self, page: ObjectListingPage, append: bool) {
        self.objects_loading = false;
        self.objects_error = None;
        if !append {
            self.prefixes = page.prefixes;
            self.objects = page.objects;
            self.selected_objects.clear();
            let total = self.prefixes.len() + self.objects.len();
            self.objects_table
                .select(if total > 0 { Some(0) } else { None });
        } else {
            for p in page.prefixes {
                if !self.prefixes.contains(&p) {
                    self.prefixes.push(p);
                }
            }
            for o in page.objects {
                if !self.objects.iter().any(|existing| existing.key == o.key) {
                    self.objects.push(o);
                }
            }
            let total = self.prefixes.len() + self.objects.len();
            if self.objects_table.selected().is_none() && total > 0 {
                self.objects_table.select(Some(0));
            }
        }
        self.next_page_token = page.next_page_token;
    }

    /// Clamp table selections after bucket or filter updates.
    pub fn clamp_selections(&mut self, filter_text: &str) {
        let b_len = self.filtered_bucket_indices(filter_text).len();
        clamp_table(&mut self.bucket_table, b_len);

        let o_len = self.filtered_object_entries(filter_text).len();
        clamp_table(&mut self.objects_table, o_len);

        let p_len = self.filtered_posture_rows(filter_text).len();
        clamp_table(&mut self.posture_table, p_len);
    }

    /// Navigate the active sub-tab's table by `delta`.
    pub fn move_selection(&mut self, delta: isize, filter_text: &str) {
        match self.tab {
            StorageTab::Buckets => {
                let len = self.filtered_bucket_indices(filter_text).len();
                move_table(&mut self.bucket_table, len, delta);
            }
            StorageTab::Objects => {
                let len = self.filtered_object_entries(filter_text).len();
                move_table(&mut self.objects_table, len, delta);
            }
            StorageTab::Posture => {
                let len = self.filtered_posture_rows(filter_text).len();
                move_table(&mut self.posture_table, len, delta);
            }
        }
    }

    pub fn jump_edge(&mut self, top: bool, filter_text: &str) {
        match self.tab {
            StorageTab::Buckets => {
                let len = self.filtered_bucket_indices(filter_text).len();
                edge_table(&mut self.bucket_table, len, top);
            }
            StorageTab::Objects => {
                let len = self.filtered_object_entries(filter_text).len();
                edge_table(&mut self.objects_table, len, top);
            }
            StorageTab::Posture => {
                let len = self.filtered_posture_rows(filter_text).len();
                edge_table(&mut self.posture_table, len, top);
            }
        }
    }
}

fn clamp_table(state: &mut TableState, len: usize) {
    if len == 0 {
        state.select(None);
    } else {
        let cur = state.selected().unwrap_or(0).min(len - 1);
        state.select(Some(cur));
    }
}

fn move_table(state: &mut TableState, len: usize, delta: isize) {
    if len == 0 {
        state.select(None);
        return;
    }
    let cur = state.selected().unwrap_or(0) as isize;
    let next = (cur + delta).clamp(0, len as isize - 1) as usize;
    state.select(Some(next));
}

fn edge_table(state: &mut TableState, len: usize, top: bool) {
    if len == 0 {
        state.select(None);
    } else if top {
        state.select(Some(0));
    } else {
        state.select(Some(len - 1));
    }
}

// ---------------------------------------------------------------------------
// Guided mutation / download forms
// ---------------------------------------------------------------------------

/// Guided Upload Object modal state (routes through dry-run `Modal::Diff`).
#[derive(Debug, Clone)]
pub struct StorageUploadForm {
    pub bucket: UnifiedBucket,
    pub object_key: Input,
    pub local_path: Input,
    pub content_type: Input,
    /// 0 = object_key, 1 = local_path, 2 = content_type
    pub active_field: usize,
    pub error: Option<String>,
}

impl StorageUploadForm {
    pub fn new(bucket: UnifiedBucket, prefix: &str) -> Self {
        Self {
            bucket,
            object_key: Input::new(prefix.to_string()),
            local_path: Input::default(),
            content_type: Input::default(),
            active_field: 0,
            error: None,
        }
    }

    pub fn active_input_mut(&mut self) -> &mut Input {
        match self.active_field {
            0 => &mut self.object_key,
            1 => &mut self.local_path,
            _ => &mut self.content_type,
        }
    }

    pub fn next_field(&mut self) {
        self.active_field = (self.active_field + 1) % 3;
    }

    pub fn prev_field(&mut self) {
        self.active_field = (self.active_field + 2) % 3;
    }

    pub fn validate(&self) -> Result<(String, String, Option<String>), String> {
        let key = self.object_key.value().trim().to_string();
        if key.is_empty() || key.ends_with('/') {
            return Err("object key must be a non-empty file path (not ending with '/')".into());
        }
        let path = self.local_path.value().trim().to_string();
        if path.is_empty() {
            return Err("local file path is required".into());
        }
        let ct = self.content_type.value().trim();
        let content_type = if ct.is_empty() {
            None
        } else {
            Some(ct.to_string())
        };
        Ok((key, path, content_type))
    }
}

/// Guided Bucket Hardening modal state (PAP / UBLA / Versioning / optional KMS key).
#[derive(Debug, Clone)]
pub struct StorageHardenForm {
    pub bucket: UnifiedBucket,
    pub enforce_pap: bool,
    pub enable_uniform_access: bool,
    pub enable_versioning: bool,
    pub kms_key_name: Input,
    /// 0 = PAP, 1 = UBLA/BucketOwnerEnforced, 2 = Versioning, 3 = KMS key
    pub active_field: usize,
    pub error: Option<String>,
}

impl StorageHardenForm {
    pub fn new(bucket: UnifiedBucket) -> Self {
        let posture = &bucket.bucket.posture;
        let existing_kms = match &posture.encryption_kind {
            EncryptionKind::CustomerManaged { key_id } => key_id.clone(),
            _ => String::new(),
        };
        Self {
            enforce_pap: posture.public_access_prevention != PublicAccessPrevention::Enforced,
            enable_uniform_access: !posture.uniform_access.unwrap_or(false),
            enable_versioning: !posture.versioning_enabled.unwrap_or(false),
            kms_key_name: Input::new(existing_kms),
            bucket,
            active_field: 0,
            error: None,
        }
    }

    pub fn field_count(&self) -> usize {
        if self.bucket.bucket.provider == CloudProvider::Gcp {
            4
        } else {
            3
        }
    }

    pub fn next_field(&mut self) {
        self.active_field = (self.active_field + 1) % self.field_count();
    }

    pub fn prev_field(&mut self) {
        let n = self.field_count();
        self.active_field = (self.active_field + n - 1) % n;
    }

    pub fn toggle_active(&mut self) {
        match self.active_field {
            0 => self.enforce_pap = !self.enforce_pap,
            1 => self.enable_uniform_access = !self.enable_uniform_access,
            2 => self.enable_versioning = !self.enable_versioning,
            _ => {}
        }
    }

    pub fn build_spec(&self) -> Result<(BucketHardeningSpec, Option<String>), String> {
        let kms = self.kms_key_name.value().trim();
        let existing_kms = match &self.bucket.bucket.posture.encryption_kind {
            EncryptionKind::CustomerManaged { key_id } => key_id.as_str(),
            _ => "",
        };
        let kms_change = if self.bucket.bucket.provider == CloudProvider::Gcp
            && !kms.is_empty()
            && kms != existing_kms
        {
            if !kms.starts_with("projects/") || !kms.contains("/cryptoKeys/") {
                return Err(
                    "GCS KMS key must look like projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>"
                        .into(),
                );
            }
            Some(kms.to_string())
        } else {
            None
        };

        if !self.enforce_pap
            && !self.enable_uniform_access
            && !self.enable_versioning
            && kms_change.is_none()
        {
            return Err("select at least one hardening control or enter a new KMS key".into());
        }

        let spec = BucketHardeningSpec {
            enforce_public_access_prevention: self.enforce_pap,
            enable_uniform_access: self.enable_uniform_access,
            enable_versioning: self.enable_versioning,
        };
        Ok((spec, kms_change))
    }
}

/// Guided Download Object modal state (streaming async download via `tokio::fs`).
#[derive(Debug, Clone)]
pub struct StorageDownloadForm {
    pub bucket: UnifiedBucket,
    pub object_key: String,
    pub size_bytes: u64,
    pub dest_path: Input,
    pub error: Option<String>,
}

impl StorageDownloadForm {
    pub fn new(bucket: UnifiedBucket, object_key: String, size_bytes: u64) -> Self {
        let suggested = default_download_filename(&object_key);
        Self {
            bucket,
            object_key,
            size_bytes,
            dest_path: Input::new(suggested),
            error: None,
        }
    }

    pub fn validate(&self) -> Result<String, String> {
        let dest = self.dest_path.value().trim().to_string();
        if dest.is_empty() {
            return Err("destination path is required".into());
        }
        Ok(dest)
    }
}

// ---------------------------------------------------------------------------
// Pure formatting & breadcrumb helpers
// ---------------------------------------------------------------------------

/// Split a bucket prefix (`"logs/2026/04/"`) into breadcrumb segments.
pub fn prefix_breadcrumbs(prefix: &str) -> Vec<&str> {
    prefix.split('/').filter(|s| !s.is_empty()).collect()
}

/// Compute the parent prefix for Backspace navigation.
/// - `"a/b/c/"` -> `Some("a/b/")`
/// - `"a/"` -> `Some("")`
/// - `""` -> `None`
pub fn parent_prefix(prefix: &str) -> Option<String> {
    let trimmed = prefix.trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.rfind('/') {
        Some(idx) => Some(format!("{}/", &trimmed[..idx])),
        None => Some(String::new()),
    }
}

/// Display label of a child prefix relative to the current `parent_prefix`.
pub fn relative_prefix_label<'a>(full_prefix: &'a str, current_prefix: &str) -> &'a str {
    full_prefix
        .strip_prefix(current_prefix)
        .filter(|s| !s.is_empty())
        .unwrap_or(full_prefix)
}

/// Display label of an object key relative to the current `current_prefix`.
pub fn relative_object_label<'a>(key: &'a str, current_prefix: &str) -> &'a str {
    key.strip_prefix(current_prefix)
        .filter(|s| !s.is_empty())
        .unwrap_or(key)
}

/// Suggest a safe local filename from an object key (basename only, no `..`).
pub fn default_download_filename(key: &str) -> String {
    let base = key
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("object.bin");
    let clean: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() || clean == "." || clean == ".." {
        "object.bin".into()
    } else {
        clean
    }
}

/// Human-friendly IEC byte formatter.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if b < MIB {
        format!("{:.1} KiB", b / KIB)
    } else if b < GIB {
        format!("{:.1} MiB", b / MIB)
    } else if b < TIB {
        format!("{:.2} GiB", b / GIB)
    } else {
        format!("{:.2} TiB", b / TIB)
    }
}

pub fn format_pap(pap: PublicAccessPrevention) -> &'static str {
    match pap {
        PublicAccessPrevention::Enforced => "enforced",
        PublicAccessPrevention::Inherited => "inherited",
        PublicAccessPrevention::Disabled => "disabled",
        PublicAccessPrevention::Unknown => "unknown",
    }
}

pub fn format_encryption(enc: &EncryptionKind) -> String {
    match enc {
        EncryptionKind::CloudManaged => "provider".into(),
        EncryptionKind::CustomerManaged { key_id } => {
            let short = key_id.rsplit('/').next().unwrap_or(key_id);
            format!("CMEK:{short}")
        }
        EncryptionKind::Unknown => "unknown".into(),
    }
}

/// Sanitize preview text for terminal rendering: strips `\r` and replaces ANSI ESC
/// and other control characters (except `\t` and `\n`) so untrusted object data
/// can never inject terminal escape sequences.
pub fn sanitize_preview_text(input: &str) -> Vec<String> {
    input
        .split('\n')
        .map(|line| {
            let line = line.strip_suffix('\r').unwrap_or(line);
            let mut out = String::with_capacity(line.len());
            for ch in line.chars() {
                if ch == '\t' {
                    out.push_str("    ");
                } else if ch.is_control() {
                    out.push('·');
                } else {
                    out.push(ch);
                }
            }
            out
        })
        .collect()
}

/// Format a bounded hex+ASCII dump (16 bytes per row) for binary previews.
pub fn format_hex_dump(bytes: &[u8], max_bytes: usize) -> Vec<String> {
    let limit = bytes.len().min(max_bytes);
    let mut lines = Vec::with_capacity(limit.div_ceil(16) + 1);
    for (row_idx, chunk) in bytes[..limit].chunks(16).enumerate() {
        let offset = row_idx * 16;
        let mut hex_part = String::with_capacity(48);
        let mut ascii_part = String::with_capacity(16);
        for (i, &b) in chunk.iter().enumerate() {
            if i == 8 {
                hex_part.push(' ');
            }
            hex_part.push_str(&format!("{b:02x} "));
            if (0x20..=0x7e).contains(&b) {
                ascii_part.push(b as char);
            } else {
                ascii_part.push('.');
            }
        }
        // Pad short final row to align ASCII column.
        let missing = 16 - chunk.len();
        if chunk.len() <= 8 {
            hex_part.push(' ');
        }
        for _ in 0..missing {
            hex_part.push_str("   ");
        }
        lines.push(format!("{offset:08x}  {hex_part} |{ascii_part}|"));
    }
    if bytes.len() > limit {
        lines.push(format!(
            "… {} more bytes in preview buffer (download for full file)",
            bytes.len() - limit
        ));
    }
    lines
}

/// Maximum preview cap exported for UI/tests (matches `kctl_cloud::storage::DEFAULT_PREVIEW_MAX_BYTES`).
pub const STORAGE_PREVIEW_MAX_BYTES: usize = DEFAULT_PREVIEW_MAX_BYTES as usize;

#[cfg(test)]
mod tests {
    use super::*;
    use kctl_cloud::storage::BucketPosture;
    use std::collections::BTreeMap;

    fn sample_bucket(
        provider: CloudProvider,
        name: &str,
        pap: PublicAccessPrevention,
    ) -> UnifiedBucket {
        UnifiedBucket::from_storage_bucket(StorageBucket {
            provider,
            name: name.into(),
            account: if provider == CloudProvider::Gcp {
                "proj-a".into()
            } else {
                "123456789012".into()
            },
            location: if provider == CloudProvider::Gcp {
                "US".into()
            } else {
                "us-east-1".into()
            },
            storage_class: "STANDARD".into(),
            created_at: "2026-01-10T00:00:00Z".into(),
            labels: BTreeMap::new(),
            posture: BucketPosture {
                public_access_prevention: pap,
                uniform_access: Some(pap == PublicAccessPrevention::Enforced),
                versioning_enabled: Some(pap == PublicAccessPrevention::Enforced),
                encryption_kind: EncryptionKind::CloudManaged,
                lifecycle_rules: 0,
                retention_locked: None,
                soft_delete_seconds: None,
            },
        })
    }

    #[test]
    fn prefix_breadcrumbs_and_parent_prefix() {
        assert!(prefix_breadcrumbs("").is_empty());
        assert_eq!(
            prefix_breadcrumbs("logs/2026/04/"),
            vec!["logs", "2026", "04"]
        );
        assert_eq!(parent_prefix(""), None);
        assert_eq!(parent_prefix("logs/"), Some(String::new()));
        assert_eq!(parent_prefix("logs/2026/"), Some("logs/".into()));
        assert_eq!(parent_prefix("logs/2026/04/"), Some("logs/2026/".into()));
    }

    #[test]
    fn download_filename_strips_paths_and_traversal() {
        assert_eq!(default_download_filename("logs/2026/app.log"), "app.log");
        assert_eq!(default_download_filename("../.."), "object.bin");
        assert_eq!(
            default_download_filename("dir/my file (1).txt"),
            "my_file__1_.txt"
        );
    }

    #[test]
    fn sanitize_preview_neutralizes_ansi_escapes() {
        let lines = sanitize_preview_text("ok\x1b[31mred\x1b[0m\r\nsecond\tcol");
        assert_eq!(lines.len(), 2);
        assert!(!lines[0].contains('\x1b'));
        assert!(lines[0].contains("·[31mred"));
        assert_eq!(lines[1], "second    col");
    }

    #[test]
    fn hex_dump_formats_binary_safely_and_bounds_length() {
        let bytes = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x41];
        let lines = format_hex_dump(&bytes, 64);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("00000000  89 50 4e 47 0d 0a 1a 0a  00 41"));
        assert!(lines[0].ends_with("|.PNG.....A|"));

        let large = vec![0x42u8; 100];
        let bounded = format_hex_dump(&large, 32);
        assert_eq!(bounded.len(), 3); // 2 rows + truncation footer
        assert!(bounded[2].contains("68 more bytes"));
    }

    #[test]
    fn pagination_append_dedups_and_tracks_token() {
        let mut st = StorageState::default();
        let b = sample_bucket(CloudProvider::Gcp, "b1", PublicAccessPrevention::Enforced);
        st.enter_bucket(&b);
        st.apply_objects_page(
            ObjectListingPage {
                prefixes: vec!["a/".into()],
                objects: vec![StorageObject {
                    bucket: "b1".into(),
                    key: "file1.txt".into(),
                    size: 12,
                    content_type: "text/plain".into(),
                    updated: String::new(),
                    etag: None,
                    storage_class: None,
                    generation: None,
                }],
                next_page_token: Some("tok-2".into()),
                truncated: true,
            },
            false,
        );
        assert_eq!(st.prefixes.len(), 1);
        assert_eq!(st.objects.len(), 1);
        assert_eq!(st.next_page_token.as_deref(), Some("tok-2"));

        st.apply_objects_page(
            ObjectListingPage {
                prefixes: vec!["a/".into(), "b/".into()],
                objects: vec![
                    StorageObject {
                        bucket: "b1".into(),
                        key: "file1.txt".into(),
                        size: 12,
                        content_type: "text/plain".into(),
                        updated: String::new(),
                        etag: None,
                        storage_class: None,
                        generation: None,
                    },
                    StorageObject {
                        bucket: "b1".into(),
                        key: "file2.txt".into(),
                        size: 40,
                        content_type: "text/plain".into(),
                        updated: String::new(),
                        etag: None,
                        storage_class: None,
                        generation: None,
                    },
                ],
                next_page_token: None,
                truncated: false,
            },
            true,
        );
        assert_eq!(st.prefixes, vec!["a/", "b/"]);
        assert_eq!(st.objects.len(), 2);
        assert!(st.next_page_token.is_none());
    }

    #[test]
    fn posture_sorting_and_provider_filtering() {
        let mut st = StorageState {
            buckets: vec![
                sample_bucket(
                    CloudProvider::Gcp,
                    "gcs-open",
                    PublicAccessPrevention::Inherited,
                ),
                sample_bucket(
                    CloudProvider::Aws,
                    "s3-hard",
                    PublicAccessPrevention::Enforced,
                ),
                sample_bucket(
                    CloudProvider::Aws,
                    "s3-open",
                    PublicAccessPrevention::Inherited,
                ),
            ],
            ..StorageState::default()
        };
        assert_eq!(st.filtered_bucket_indices("").len(), 3);
        st.provider_filter = StorageProviderFilter::Aws;
        assert_eq!(st.filtered_bucket_indices("").len(), 2);
        st.provider_filter = StorageProviderFilter::All;

        let posture = st.filtered_posture_rows("");
        assert!(!posture.is_empty());
        // Sorted highest severity first.
        for pair in posture.windows(2) {
            let a = st.buckets[pair[0].bucket_idx].findings[pair[0].finding_idx].severity;
            let b = st.buckets[pair[1].bucket_idx].findings[pair[1].finding_idx].severity;
            assert!(storage_severity_rank(a) >= storage_severity_rank(b));
        }
    }

    #[test]
    fn harden_form_validates_kms_and_at_least_one_control() {
        let b = sample_bucket(
            CloudProvider::Gcp,
            "gcs-hard",
            PublicAccessPrevention::Enforced,
        );
        let mut form = StorageHardenForm::new(b);
        assert!(form.build_spec().is_err());
        form.kms_key_name = Input::new("bad-kms".into());
        assert!(form.build_spec().is_err());
        form.kms_key_name = Input::new("projects/p1/locations/us/keyRings/r1/cryptoKeys/k1".into());
        let (spec, kms) = form.build_spec().unwrap();
        assert!(!spec.enforce_public_access_prevention);
        assert_eq!(
            kms.as_deref(),
            Some("projects/p1/locations/us/keyRings/r1/cryptoKeys/k1")
        );
    }

    #[test]
    fn upload_and_download_forms_validate() {
        let b = sample_bucket(CloudProvider::Aws, "s3-b", PublicAccessPrevention::Enforced);
        let mut up = StorageUploadForm::new(b.clone(), "logs/");
        assert!(up.validate().is_err());
        up.object_key = Input::new("logs/app.json".into());
        assert!(up.validate().is_err());
        up.local_path = Input::new("/tmp/app.json".into());
        up.content_type = Input::new("application/json".into());
        let (k, p, ct) = up.validate().unwrap();
        assert_eq!(k, "logs/app.json");
        assert_eq!(p, "/tmp/app.json");
        assert_eq!(ct.as_deref(), Some("application/json"));

        let mut dl = StorageDownloadForm::new(b, "logs/app.json".into(), 1024);
        assert_eq!(dl.dest_path.value(), "app.json");
        assert_eq!(dl.validate().unwrap(), "app.json");
        dl.dest_path = Input::default();
        assert!(dl.validate().is_err());
    }
}
