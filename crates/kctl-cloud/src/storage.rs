//! Provider-neutral object storage contracts (GCS, AWS S3, and future clouds).
//!
//! Pure domain models and security posture auditing — zero I/O, zero terminal
//! dependencies. Wire protocols live in per-cloud crates (`kctl-gcp`, `kctl-aws`).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::plan::ResourceId;
use crate::provider::CloudProvider;

/// Default maximum bytes fetched for bounded object previews (64 KiB).
pub const DEFAULT_PREVIEW_MAX_BYTES: u64 = 64 * 1024;

/// Finding code emitted when public access prevention is not enforced.
pub const FINDING_PUBLIC_ACCESS_NOT_ENFORCED: &str = "STORAGE_PUBLIC_ACCESS_NOT_ENFORCED";
/// Finding code emitted when uniform bucket-level access is explicitly disabled.
pub const FINDING_UNIFORM_ACCESS_DISABLED: &str = "STORAGE_UNIFORM_ACCESS_DISABLED";
/// Finding code emitted when object versioning is not enabled.
pub const FINDING_VERSIONING_DISABLED: &str = "STORAGE_VERSIONING_DISABLED";
/// Finding code emitted when customer-managed encryption (CMEK / SSE-KMS) is not configured.
pub const FINDING_NO_CMEK: &str = "STORAGE_NO_CMEK";

/// Public access prevention / block-public-access state across cloud providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicAccessPrevention {
    /// Public access is explicitly blocked/enforced at bucket level.
    Enforced,
    /// Inherits org/folder policy (GCS `inherited`); not enforced on the bucket itself.
    Inherited,
    /// Public access block is disabled or absent.
    Disabled,
    /// Posture could not be determined (e.g. missing metadata or denied read).
    #[default]
    Unknown,
}

impl PublicAccessPrevention {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enforced => "enforced",
            Self::Inherited => "inherited",
            Self::Disabled => "disabled",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for PublicAccessPrevention {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Bucket server-side encryption mode.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EncryptionKind {
    /// Cloud-managed default encryption (Google-managed / AWS SSE-S3 AES256).
    CloudManaged,
    /// Customer-managed KMS key (GCS CMEK / AWS SSE-KMS).
    CustomerManaged { key_id: String },
    /// Encryption configuration could not be determined.
    #[default]
    Unknown,
}

impl EncryptionKind {
    /// True when encrypted with a customer-managed KMS key.
    pub fn is_cmek(&self) -> bool {
        matches!(self, Self::CustomerManaged { .. })
    }

    /// Short human-readable label for tables and diffs.
    pub fn label(&self) -> Cow<'_, str> {
        match self {
            Self::CloudManaged => Cow::Borrowed("cloud-managed"),
            Self::CustomerManaged { key_id } if key_id.is_empty() => Cow::Borrowed("cmek"),
            Self::CustomerManaged { key_id } => Cow::Owned(format!("cmek({key_id})")),
            Self::Unknown => Cow::Borrowed("unknown"),
        }
    }
}

impl fmt::Display for EncryptionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label())
    }
}

/// Security and lifecycle posture of an object storage bucket.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BucketPosture {
    pub public_access_prevention: PublicAccessPrevention,
    /// Uniform bucket-level access (GCS); `None` for providers without an equivalent toggle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uniform_access: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versioning_enabled: Option<bool>,
    pub encryption_kind: EncryptionKind,
    pub lifecycle_rules: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_locked: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soft_delete_seconds: Option<u64>,
}

/// Provider-neutral representation of an object storage bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageBucket {
    pub provider: CloudProvider,
    /// Tenant unit: GCP project ID or AWS account ID.
    pub account: String,
    pub name: String,
    /// Region or multi-region location (e.g. `US`, `us-central1`, `us-east-1`).
    pub location: String,
    pub storage_class: String,
    pub created_at: String,
    pub posture: BucketPosture,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

impl StorageBucket {
    /// Canonical provider-tagged [`ResourceId`] for mutation plans and cross-cloud views.
    pub fn resource_id(&self) -> ResourceId {
        let (service, native_id) = match self.provider {
            CloudProvider::Gcp => ("storage", format!("gs://{}", self.name)),
            CloudProvider::Aws => ("s3", format!("arn:aws:s3:::{}", self.name)),
            CloudProvider::Azure => (
                "storage",
                format!("subscriptions/{}/storage/{}", self.account, self.name),
            ),
            CloudProvider::Hwc => ("obs", format!("obs://{}", self.name)),
        };
        ResourceId::for_provider(
            self.provider,
            service,
            &self.account,
            &self.location,
            &self.name,
            native_id,
        )
    }
}

/// Provider-neutral object (key) metadata inside a bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageObject {
    pub bucket: String,
    pub key: String,
    pub size: u64,
    pub updated: String,
    pub content_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
}

/// One page of a delimiter-aware (`/`) object listing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectListingPage {
    pub prefixes: Vec<String>,
    pub objects: Vec<StorageObject>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_page_token: Option<String>,
    pub truncated: bool,
}

/// Bounded object preview payload fetched via HTTP `Range` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectPreview {
    pub bucket: String,
    pub key: String,
    pub bytes: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_size: Option<u64>,
    pub truncated: bool,
    pub content_type: String,
    pub is_binary: bool,
}

impl ObjectPreview {
    /// Construct a preview and classify binary vs text content automatically.
    pub fn from_bytes(
        bucket: impl Into<String>,
        key: impl Into<String>,
        bytes: Vec<u8>,
        total_size: Option<u64>,
        truncated: bool,
        content_type: impl Into<String>,
    ) -> Self {
        let content_type = content_type.into();
        let is_binary = is_likely_binary(&bytes, &content_type);
        Self {
            bucket: bucket.into(),
            key: key.into(),
            bytes,
            total_size,
            truncated,
            content_type,
            is_binary,
        }
    }

    /// Return a UTF-8 preview string when the object is text (returns `None` for binary).
    pub fn utf8_preview(&self) -> Option<String> {
        if self.is_binary {
            return None;
        }
        Some(String::from_utf8_lossy(&self.bytes).into_owned())
    }

    /// Return a lossy UTF-8 representation regardless of binary classification.
    pub fn as_utf8_lossy(&self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
    }
}

/// Heuristic binary-vs-text classifier combining MIME type and payload inspection.
pub fn is_likely_binary(bytes: &[u8], content_type: &str) -> bool {
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    if !mime.is_empty() {
        let binary_mime = mime.starts_with("image/")
            || mime.starts_with("audio/")
            || mime.starts_with("video/")
            || mime.starts_with("font/")
            || matches!(
                mime.as_str(),
                "application/pdf"
                    | "application/zip"
                    | "application/gzip"
                    | "application/x-gzip"
                    | "application/x-tar"
                    | "application/x-bzip2"
                    | "application/zstd"
                    | "application/wasm"
                    | "application/protobuf"
                    | "application/x-protobuf"
                    | "application/vnd.apache.parquet"
            );
        if binary_mime {
            return true;
        }
    }

    if bytes.is_empty() {
        return false;
    }

    // Inspect at most the first 8 KiB for NUL bytes, control chars, and UTF-8 validity.
    let sample = &bytes[..bytes.len().min(8192)];
    if sample.contains(&0u8) {
        return true;
    }

    // Allow an incomplete trailing UTF-8 sequence (up to 3 bytes) when a ranged read
    // slices a multi-byte character at the boundary.
    let utf8_ok = match std::str::from_utf8(sample) {
        Ok(_) => true,
        Err(e) => e.error_len().is_none() && sample.len().saturating_sub(e.valid_up_to()) <= 3,
    };
    if !utf8_ok {
        return true;
    }

    let control_count = sample
        .iter()
        .filter(|&&b| b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t' | 0x0c))
        .count();
    control_count * 10 > sample.len()
}

/// Parse total object byte length from an HTTP `Content-Range` header.
///
/// Handles both partial ranges (`bytes 0-65535/1048576` -> `Some(1048576)`)
/// and unsatisfied ranges (`bytes */0` -> `Some(0)`). Returns `None` for `*`.
pub fn parse_content_range_total(header: &str) -> Option<u64> {
    let (_, total) = header.rsplit_once('/')?;
    total.trim().parse::<u64>().ok()
}

/// Severity ranking for bucket posture findings (most severe first).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageSeverity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl StorageSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
        }
    }
}

impl fmt::Display for StorageSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One actionable security/governance finding produced by [`audit_bucket_posture`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageFinding {
    pub severity: StorageSeverity,
    pub code: String,
    pub title: String,
    pub detail: String,
    pub recommendation: String,
}

/// Desired bucket hardening actions for dry-run planning and mutation apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BucketHardeningSpec {
    pub enforce_public_access_prevention: bool,
    pub enable_uniform_access: bool,
    pub enable_versioning: bool,
}

impl BucketHardeningSpec {
    /// Recommended baseline hardening (block public access, uniform access, versioning).
    pub fn recommended() -> Self {
        Self {
            enforce_public_access_prevention: true,
            enable_uniform_access: true,
            enable_versioning: true,
        }
    }
}

/// Pure bucket posture audit shared across GCP Cloud Storage and AWS S3.
///
/// Rules:
/// - Non-enforced public access prevention -> [`StorageSeverity::High`]
/// - Uniform bucket-level access explicitly disabled (`Some(false)`) -> [`StorageSeverity::Medium`]
/// - Versioning disabled or unset -> [`StorageSeverity::Low`]
/// - Missing customer-managed encryption (CMEK / SSE-KMS) -> [`StorageSeverity::Info`]
pub fn audit_bucket_posture(bucket: &StorageBucket) -> Vec<StorageFinding> {
    let mut findings = Vec::new();
    let p = &bucket.posture;

    if p.public_access_prevention != PublicAccessPrevention::Enforced {
        findings.push(StorageFinding {
            severity: StorageSeverity::High,
            code: FINDING_PUBLIC_ACCESS_NOT_ENFORCED.to_string(),
            title: "Public access prevention is not enforced".to_string(),
            detail: format!(
                "Bucket '{}' ({}) has public_access_prevention={}.",
                bucket.name, bucket.provider, p.public_access_prevention
            ),
            recommendation: "Enforce bucket-level public access prevention / block public access."
                .to_string(),
        });
    }

    if p.uniform_access == Some(false) {
        findings.push(StorageFinding {
            severity: StorageSeverity::Medium,
            code: FINDING_UNIFORM_ACCESS_DISABLED.to_string(),
            title: "Uniform bucket-level access is disabled".to_string(),
            detail: format!(
                "Bucket '{}' allows fine-grained legacy ACLs alongside IAM policies.",
                bucket.name
            ),
            recommendation: "Enable uniform bucket-level access to standardize permissions on IAM."
                .to_string(),
        });
    }

    if p.versioning_enabled != Some(true) {
        findings.push(StorageFinding {
            severity: StorageSeverity::Low,
            code: FINDING_VERSIONING_DISABLED.to_string(),
            title: "Object versioning is disabled".to_string(),
            detail: format!(
                "Bucket '{}' does not retain prior object versions on overwrite or delete.",
                bucket.name
            ),
            recommendation:
                "Enable object versioning with a lifecycle rule to bound storage overhead."
                    .to_string(),
        });
    }

    if !p.encryption_kind.is_cmek() {
        findings.push(StorageFinding {
            severity: StorageSeverity::Info,
            code: FINDING_NO_CMEK.to_string(),
            title: "Bucket uses provider-managed encryption (no CMEK)".to_string(),
            detail: format!(
                "Bucket '{}' encryption is {} rather than a customer-managed KMS key.",
                bucket.name, p.encryption_kind
            ),
            recommendation:
                "Configure a customer-managed KMS key if compliance requires key ownership."
                    .to_string(),
        });
    }

    findings.sort_by_key(|f| f.severity);
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_bucket(provider: CloudProvider, posture: BucketPosture) -> StorageBucket {
        StorageBucket {
            provider,
            account: "demo-project".into(),
            name: "demo-bucket".into(),
            location: "us-central1".into(),
            storage_class: "STANDARD".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            posture,
            labels: BTreeMap::new(),
        }
    }

    #[test]
    fn audit_flags_all_four_posture_gaps_in_severity_order() {
        let bucket = sample_bucket(
            CloudProvider::Gcp,
            BucketPosture {
                public_access_prevention: PublicAccessPrevention::Inherited,
                uniform_access: Some(false),
                versioning_enabled: Some(false),
                encryption_kind: EncryptionKind::CloudManaged,
                lifecycle_rules: 0,
                retention_locked: None,
                soft_delete_seconds: None,
            },
        );
        let findings = audit_bucket_posture(&bucket);
        assert_eq!(findings.len(), 4);
        assert_eq!(findings[0].severity, StorageSeverity::High);
        assert_eq!(findings[0].code, FINDING_PUBLIC_ACCESS_NOT_ENFORCED);
        assert_eq!(findings[1].severity, StorageSeverity::Medium);
        assert_eq!(findings[1].code, FINDING_UNIFORM_ACCESS_DISABLED);
        assert_eq!(findings[2].severity, StorageSeverity::Low);
        assert_eq!(findings[2].code, FINDING_VERSIONING_DISABLED);
        assert_eq!(findings[3].severity, StorageSeverity::Info);
        assert_eq!(findings[3].code, FINDING_NO_CMEK);
    }

    #[test]
    fn audit_skips_uniform_access_when_none_and_passes_fully_hardened() {
        let bucket = sample_bucket(
            CloudProvider::Aws,
            BucketPosture {
                public_access_prevention: PublicAccessPrevention::Enforced,
                uniform_access: None,
                versioning_enabled: Some(true),
                encryption_kind: EncryptionKind::CustomerManaged {
                    key_id: "arn:aws:kms:us-east-1:111122223333:key/demo-key".into(),
                },
                lifecycle_rules: 2,
                retention_locked: Some(true),
                soft_delete_seconds: None,
            },
        );
        assert!(audit_bucket_posture(&bucket).is_empty());
    }

    #[test]
    fn binary_detection_and_utf8_preview_work() {
        assert!(!is_likely_binary(b"hello world\n", "text/plain"));
        assert!(!is_likely_binary(b"", "application/octet-stream"));
        assert!(is_likely_binary(b"\x89PNG\r\n\x1a\n\0\0", "image/png"));
        assert!(is_likely_binary(b"abc\0def", "text/plain"));
        assert!(is_likely_binary(&[0xff, 0xfe, 0xfd, 0xfc], ""));

        // Truncated multi-byte UTF-8 sequence at end should still be treated as text.
        let mut truncated_utf8 = "hello ".as_bytes().to_vec();
        truncated_utf8.extend_from_slice(&[0xE2, 0x9C]); // first 2 bytes of check mark
        assert!(!is_likely_binary(&truncated_utf8, "text/plain"));

        let text_preview = ObjectPreview::from_bytes(
            "demo-bucket",
            "notes.txt",
            b"line1\nline2".to_vec(),
            Some(11),
            false,
            "text/plain",
        );
        assert!(!text_preview.is_binary);
        assert_eq!(text_preview.utf8_preview().as_deref(), Some("line1\nline2"));

        let bin_preview = ObjectPreview::from_bytes(
            "demo-bucket",
            "blob.bin",
            vec![0, 1, 2, 3],
            Some(4),
            false,
            "application/octet-stream",
        );
        assert!(bin_preview.is_binary);
        assert_eq!(bin_preview.utf8_preview(), None);
    }

    #[test]
    fn parses_content_range_total_sizes() {
        assert_eq!(
            parse_content_range_total("bytes 0-65535/1048576"),
            Some(1048576)
        );
        assert_eq!(parse_content_range_total("bytes */0"), Some(0));
        assert_eq!(parse_content_range_total("bytes 0-10/*"), None);
        assert_eq!(parse_content_range_total("invalid"), None);
    }

    #[test]
    fn storage_bucket_resource_id_formats_per_provider() {
        let gcp = sample_bucket(CloudProvider::Gcp, BucketPosture::default());
        assert_eq!(gcp.resource_id().full_name, "gs://demo-bucket");
        assert_eq!(gcp.resource_id().service, "storage");

        let aws = sample_bucket(CloudProvider::Aws, BucketPosture::default());
        assert_eq!(aws.resource_id().full_name, "arn:aws:s3:::demo-bucket");
        assert_eq!(aws.resource_id().service, "s3");
    }
}
