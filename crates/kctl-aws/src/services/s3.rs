//! Hand-rolled AWS S3 service adapter: SigV4 REST/XML operations, bucket posture
//! discovery (`PublicAccessBlock`, `Versioning`, `Encryption`, `Location`),
//! paginated `ListObjectsV2`, bounded ranged previews, streaming download/upload,
//! and dry-run/apply mutation planning.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use futures::future::join_all;
use futures::stream::{self, StreamExt};
use kctl_cloud::storage::{
    BucketHardeningSpec, BucketPosture, EncryptionKind, ObjectListingPage, ObjectPreview,
    PublicAccessPrevention, StorageBucket, StorageFinding, StorageObject, audit_bucket_posture,
    parse_content_range_total,
};
use kctl_cloud::{
    ApplyOptions, BatchMutationReport, ChangeDisposition, CloudError, CloudProvider,
    CloudScopeTree, ColumnSpec, ColumnWidth, FieldDiff, PlannedChange, ResourceId, ScanTarget,
    SortVal, TabularRow, TimingStats, ViewCapabilities, ViewSpec,
};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::sync::Semaphore;

use crate::client::AwsClient;

const DEFAULT_CONCURRENCY: usize = 8;

pub const S3_COLUMNS: &[ColumnSpec] = &[
    ColumnSpec::col("account", "ACCOUNT", ColumnWidth::Fixed(14), false),
    ColumnSpec::col("region", "REGION", ColumnWidth::Fixed(16), false),
    ColumnSpec::col("name", "BUCKET", ColumnWidth::Min(22), false),
    ColumnSpec::col(
        "public_access",
        "PUBLIC ACCESS",
        ColumnWidth::Fixed(14),
        false,
    ),
    ColumnSpec::col("versioning", "VERSIONING", ColumnWidth::Fixed(11), false),
    ColumnSpec::col("encryption", "ENCRYPTION", ColumnWidth::Fixed(16), true),
    ColumnSpec::col("findings", "FINDINGS", ColumnWidth::Fixed(9), false),
    ColumnSpec::extra("created", "CREATED", ColumnWidth::Fixed(22)),
];

pub const S3_VIEW: ViewSpec = ViewSpec {
    provider: CloudProvider::Aws,
    key: "s3",
    label: "S3 Buckets",
    aliases: &["buckets", "storage"],
    columns: S3_COLUMNS,
    capabilities: ViewCapabilities {
        discover: true,
        mutate: true,
        logs: false,
        metrics: false,
        explain: true,
        investigate: false,
    },
};

/// Summary entry returned by S3 `ListBuckets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3BucketSummary {
    pub name: String,
    pub creation_date: String,
}

/// Normalized S3 bucket row implementing [`TabularRow`] for the multi-cloud TUI/CLI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct S3BucketRow {
    pub bucket: StorageBucket,
    pub findings: Vec<StorageFinding>,
    pub raw: Value,
}

impl TabularRow for S3BucketRow {
    fn resource_id(&self) -> ResourceId {
        self.bucket.resource_id()
    }

    fn cell(&self, col_key: &str) -> Cow<'_, str> {
        match col_key {
            "account" => Cow::Borrowed(&self.bucket.account),
            "region" => Cow::Borrowed(&self.bucket.location),
            "name" => Cow::Borrowed(&self.bucket.name),
            "public_access" => Cow::Borrowed(self.bucket.posture.public_access_prevention.as_str()),
            "versioning" => match self.bucket.posture.versioning_enabled {
                Some(true) => Cow::Borrowed("enabled"),
                Some(false) => Cow::Borrowed("disabled"),
                None => Cow::Borrowed("unknown"),
            },
            "encryption" => self.bucket.posture.encryption_kind.label(),
            "findings" => Cow::Owned(self.findings.len().to_string()),
            "created" => Cow::Borrowed(&self.bucket.created_at),
            _ => Cow::Borrowed("-"),
        }
    }

    fn sort_val(&self, col_key: &str) -> SortVal {
        match col_key {
            "findings" => SortVal::Num(self.findings.len() as i64),
            _ => SortVal::Text(self.cell(col_key).to_ascii_lowercase()),
        }
    }

    fn raw(&self) -> &Value {
        &self.raw
    }
}

/// Multi-account S3 discovery output.
#[derive(Debug, Clone, Default)]
pub struct S3DiscoveryResult {
    pub rows: Vec<S3BucketRow>,
    pub scanned_targets: Vec<ScanTarget>,
    pub warnings: Vec<String>,
}

/// Typed S3 object/bucket mutations routed through dry-run planning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum S3Mutation {
    UploadObject {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
        region: String,
        bucket: String,
        key: String,
        local_path: PathBuf,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        content_type: Option<String>,
    },
    DeleteObject {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
        region: String,
        bucket: String,
        key: String,
    },
    HardenBucket {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
        region: String,
        bucket: String,
        spec: BucketHardeningSpec,
    },
}

/// Dry-run mutation plan for AWS S3 operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct S3MutationPlan {
    pub mutations: Vec<S3Mutation>,
    pub changes: Vec<PlannedChange>,
    pub warnings: Vec<String>,
}

/// List all buckets owned by the authenticated account (`GET /`).
pub async fn list_buckets(
    client: &AwsClient,
    region: &str,
    account_id: Option<&str>,
) -> Result<Vec<S3BucketSummary>, CloudError> {
    let xml = client
        .s3_request_xml(region, Method::GET, None, None, &[], b"", None, account_id)
        .await?;
    parse_list_buckets_xml(&xml)
}

/// Parse S3 `ListAllMyBucketsResult` XML.
pub fn parse_list_buckets_xml(xml: &str) -> Result<Vec<S3BucketSummary>, CloudError> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| CloudError::transport(CloudProvider::Aws, format!("invalid S3 XML: {e}")))?;
    let mut out = Vec::new();
    for node in doc.descendants().filter(|n| n.has_tag_name("Bucket")) {
        let name = child_text(node, "Name");
        if name.is_empty() {
            continue;
        }
        out.push(S3BucketSummary {
            name,
            creation_date: child_text(node, "CreationDate"),
        });
    }
    Ok(out)
}

/// Fetch a bucket's AWS region (`GET /{bucket}?location=`).
pub async fn get_bucket_location(
    client: &AwsClient,
    region: &str,
    bucket: &str,
    account_id: Option<&str>,
) -> Result<String, CloudError> {
    let xml = client
        .s3_request_xml(
            region,
            Method::GET,
            Some(bucket),
            None,
            &[("location".to_string(), String::new())],
            b"",
            None,
            account_id,
        )
        .await?;
    parse_bucket_location_xml(&xml)
}

/// Parse `<LocationConstraint>` XML (empty -> `"us-east-1"`, `"EU"` -> `"eu-west-1"`).
pub fn parse_bucket_location_xml(xml: &str) -> Result<String, CloudError> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| CloudError::transport(CloudProvider::Aws, format!("invalid S3 XML: {e}")))?;
    let raw = doc.root_element().text().map(str::trim).unwrap_or("");
    Ok(match raw {
        "" => "us-east-1".to_string(),
        "EU" => "eu-west-1".to_string(),
        other => other.to_string(),
    })
}

/// Fetch S3 Block Public Access configuration (`GET /{bucket}?publicAccessBlock=`).
///
/// A `404 NoSuchPublicAccessBlockConfiguration` maps cleanly to [`PublicAccessPrevention::Disabled`].
pub async fn get_public_access_block(
    client: &AwsClient,
    region: &str,
    bucket: &str,
    account_id: Option<&str>,
) -> Result<PublicAccessPrevention, CloudError> {
    match client
        .s3_request_xml(
            region,
            Method::GET,
            Some(bucket),
            None,
            &[("publicAccessBlock".to_string(), String::new())],
            b"",
            None,
            account_id,
        )
        .await
    {
        Ok(xml) => parse_public_access_block_xml(&xml),
        Err(e) if e.is_not_found() => Ok(PublicAccessPrevention::Disabled),
        Err(e) => Err(e),
    }
}

/// Parse `<PublicAccessBlockConfiguration>` XML into [`PublicAccessPrevention`].
pub fn parse_public_access_block_xml(xml: &str) -> Result<PublicAccessPrevention, CloudError> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| CloudError::transport(CloudProvider::Aws, format!("invalid S3 XML: {e}")))?;
    let root = doc.root_element();
    let flag = |tag: &str| child_text(root, tag).eq_ignore_ascii_case("true");
    if flag("BlockPublicAcls")
        && flag("IgnorePublicAcls")
        && flag("BlockPublicPolicy")
        && flag("RestrictPublicBuckets")
    {
        Ok(PublicAccessPrevention::Enforced)
    } else {
        Ok(PublicAccessPrevention::Disabled)
    }
}

/// Fetch bucket versioning status (`GET /{bucket}?versioning=`).
pub async fn get_bucket_versioning(
    client: &AwsClient,
    region: &str,
    bucket: &str,
    account_id: Option<&str>,
) -> Result<bool, CloudError> {
    let xml = client
        .s3_request_xml(
            region,
            Method::GET,
            Some(bucket),
            None,
            &[("versioning".to_string(), String::new())],
            b"",
            None,
            account_id,
        )
        .await?;
    parse_bucket_versioning_xml(&xml)
}

/// Parse `<VersioningConfiguration>` XML (`Enabled` -> `true`, otherwise `false`).
pub fn parse_bucket_versioning_xml(xml: &str) -> Result<bool, CloudError> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| CloudError::transport(CloudProvider::Aws, format!("invalid S3 XML: {e}")))?;
    let status = child_text(doc.root_element(), "Status");
    Ok(status.eq_ignore_ascii_case("Enabled"))
}

/// Fetch default bucket server-side encryption (`GET /{bucket}?encryption=`).
///
/// A `404 ServerSideEncryptionConfigurationNotFoundError` maps to [`EncryptionKind::CloudManaged`].
pub async fn get_bucket_encryption(
    client: &AwsClient,
    region: &str,
    bucket: &str,
    account_id: Option<&str>,
) -> Result<EncryptionKind, CloudError> {
    match client
        .s3_request_xml(
            region,
            Method::GET,
            Some(bucket),
            None,
            &[("encryption".to_string(), String::new())],
            b"",
            None,
            account_id,
        )
        .await
    {
        Ok(xml) => parse_bucket_encryption_xml(&xml),
        Err(e) if e.is_not_found() => Ok(EncryptionKind::CloudManaged),
        Err(e) => Err(e),
    }
}

/// Parse `<ServerSideEncryptionConfiguration>` XML into [`EncryptionKind`].
pub fn parse_bucket_encryption_xml(xml: &str) -> Result<EncryptionKind, CloudError> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| CloudError::transport(CloudProvider::Aws, format!("invalid S3 XML: {e}")))?;
    let Some(default_node) = doc
        .descendants()
        .find(|n| n.has_tag_name("ApplyServerSideEncryptionByDefault"))
    else {
        return Ok(EncryptionKind::Unknown);
    };
    let algo = child_text(default_node, "SSEAlgorithm");
    match algo.as_str() {
        "aws:kms" | "aws:kms:dsse" => {
            let key_id = child_text(default_node, "KMSMasterKeyID");
            Ok(EncryptionKind::CustomerManaged {
                key_id: if key_id.is_empty() {
                    "aws/s3".to_string()
                } else {
                    key_id
                },
            })
        }
        "AES256" => Ok(EncryptionKind::CloudManaged),
        _ => Ok(EncryptionKind::Unknown),
    }
}

/// Paginated delimiter-aware S3 `ListObjectsV2` (`GET /{bucket}?list-type=2&delimiter=/`).
pub async fn list_objects_v2(
    client: &AwsClient,
    region: &str,
    bucket: &str,
    prefix: &str,
    continuation_token: Option<&str>,
    max_keys: u32,
    account_id: Option<&str>,
) -> Result<ObjectListingPage, CloudError> {
    let mut query = vec![
        ("list-type".to_string(), "2".to_string()),
        ("delimiter".to_string(), "/".to_string()),
        ("max-keys".to_string(), max_keys.max(1).to_string()),
    ];
    if !prefix.is_empty() {
        query.push(("prefix".to_string(), prefix.to_string()));
    }
    if let Some(tok) = continuation_token.filter(|s| !s.is_empty()) {
        query.push(("continuation-token".to_string(), tok.to_string()));
    }
    let xml = client
        .s3_request_xml(
            region,
            Method::GET,
            Some(bucket),
            None,
            &query,
            b"",
            None,
            account_id,
        )
        .await?;
    parse_list_objects_v2_xml(bucket, &xml)
}

/// Parse S3 `ListBucketResult` XML into neutral [`ObjectListingPage`].
pub fn parse_list_objects_v2_xml(bucket: &str, xml: &str) -> Result<ObjectListingPage, CloudError> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| CloudError::transport(CloudProvider::Aws, format!("invalid S3 XML: {e}")))?;
    let root = doc.root_element();

    let mut prefixes = Vec::new();
    for cp in root.children().filter(|n| n.has_tag_name("CommonPrefixes")) {
        let p = child_text(cp, "Prefix");
        if !p.is_empty() {
            prefixes.push(p);
        }
    }

    let mut objects = Vec::new();
    for item in root.children().filter(|n| n.has_tag_name("Contents")) {
        let key = child_text(item, "Key");
        if key.is_empty() {
            continue;
        }
        let size = child_text(item, "Size").parse::<u64>().unwrap_or(0);
        let updated = child_text(item, "LastModified");
        let etag = {
            let raw = child_text(item, "ETag");
            let trimmed = raw.trim_matches('"');
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        };
        let storage_class = {
            let sc = child_text(item, "StorageClass");
            if sc.is_empty() { None } else { Some(sc) }
        };
        objects.push(StorageObject {
            bucket: bucket.to_string(),
            key,
            size,
            updated,
            content_type: String::new(),
            etag,
            generation: None,
            storage_class,
        });
    }

    let truncated = child_text(root, "IsTruncated").eq_ignore_ascii_case("true");
    let next_page_token = {
        let tok = child_text(root, "NextContinuationToken");
        if tok.is_empty() { None } else { Some(tok) }
    };

    Ok(ObjectListingPage {
        prefixes,
        objects,
        next_page_token,
        truncated,
    })
}

/// Bounded ranged S3 object preview (`Range: bytes=0-{max-1}`), handling 206, 200, and 416.
pub async fn preview_object(
    client: &AwsClient,
    region: &str,
    bucket: &str,
    key: &str,
    max_bytes: u64,
    account_id: Option<&str>,
) -> Result<ObjectPreview, CloudError> {
    if max_bytes == 0 {
        return Ok(ObjectPreview::from_bytes(
            bucket,
            key,
            Vec::new(),
            None,
            false,
            "",
        ));
    }
    let range_header = format!("bytes=0-{}", max_bytes - 1);
    let mut resp = client
        .s3_request_stream(
            region,
            Method::GET,
            bucket,
            key,
            &[],
            &[("Range".to_string(), range_header)],
            &[416],
            account_id,
        )
        .await?;

    let status = resp.status().as_u16();
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let content_range_total = resp
        .headers()
        .get(reqwest::header::CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_content_range_total);
    let content_length = resp
        .headers()
        .get(reqwest::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());

    if status == 416 {
        return Ok(ObjectPreview::from_bytes(
            bucket,
            key,
            Vec::new(),
            content_range_total.or(Some(0)),
            false,
            content_type,
        ));
    }

    let limit = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    let mut buf = Vec::with_capacity(limit.min(64 * 1024));
    let mut hit_cap = false;
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        CloudError::transport(CloudProvider::Aws, format!("read S3 preview chunk: {e}"))
    })? {
        let remaining = limit.saturating_sub(buf.len());
        if remaining == 0 {
            hit_cap = true;
            break;
        }
        if chunk.len() > remaining {
            buf.extend_from_slice(&chunk[..remaining]);
            hit_cap = true;
            break;
        }
        buf.extend_from_slice(&chunk);
    }

    let total_size = if status == 206 {
        content_range_total.or(content_length)
    } else {
        content_length.or(Some(buf.len() as u64))
    };
    let truncated = hit_cap || total_size.is_some_and(|t| t > buf.len() as u64);
    Ok(ObjectPreview::from_bytes(
        bucket,
        key,
        buf,
        total_size,
        truncated,
        content_type,
    ))
}

/// True streaming S3 download directly to a local file (never buffers full object in RAM).
pub async fn download_object_to_file(
    client: &AwsClient,
    region: &str,
    bucket: &str,
    key: &str,
    dest: &Path,
    account_id: Option<&str>,
) -> Result<u64, CloudError> {
    let mut resp = client
        .s3_request_stream(region, Method::GET, bucket, key, &[], &[], &[], account_id)
        .await?;

    if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        tokio::fs::create_dir_all(parent).await.map_err(|e| {
            CloudError::transport(
                CloudProvider::Aws,
                format!("create parent dir {}: {e}", parent.display()),
            )
        })?;
    }
    let mut file = tokio::fs::File::create(dest).await.map_err(|e| {
        CloudError::transport(
            CloudProvider::Aws,
            format!("create {}: {e}", dest.display()),
        )
    })?;
    let mut written: u64 = 0;
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        CloudError::transport(CloudProvider::Aws, format!("read S3 download chunk: {e}"))
    })? {
        file.write_all(&chunk).await.map_err(|e| {
            CloudError::transport(CloudProvider::Aws, format!("write {}: {e}", dest.display()))
        })?;
        written += chunk.len() as u64;
    }
    file.flush().await.map_err(|e| {
        CloudError::transport(CloudProvider::Aws, format!("flush {}: {e}", dest.display()))
    })?;
    Ok(written)
}

/// Streaming S3 PUT from a local file (`x-amz-content-sha256: UNSIGNED-PAYLOAD`).
pub async fn upload_object_from_file(
    client: &AwsClient,
    region: &str,
    bucket: &str,
    key: &str,
    src: &Path,
    content_type: Option<&str>,
    account_id: Option<&str>,
) -> Result<Option<String>, CloudError> {
    let ct = content_type.unwrap_or("application/octet-stream");
    client
        .s3_upload_file(region, bucket, key, src, ct, account_id)
        .await
}

/// Delete an object from S3 (`DELETE /{bucket}/{key}`).
pub async fn delete_object(
    client: &AwsClient,
    region: &str,
    bucket: &str,
    key: &str,
    account_id: Option<&str>,
) -> Result<(), CloudError> {
    client
        .s3_request_xml(
            region,
            Method::DELETE,
            Some(bucket),
            Some(key),
            &[],
            b"",
            None,
            account_id,
        )
        .await?;
    Ok(())
}

/// Enforce all four S3 Block Public Access flags (`PUT /{bucket}?publicAccessBlock=`).
pub async fn put_public_access_block(
    client: &AwsClient,
    region: &str,
    bucket: &str,
    account_id: Option<&str>,
) -> Result<(), CloudError> {
    const BODY: &str = concat!(
        "<PublicAccessBlockConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
        "<BlockPublicAcls>true</BlockPublicAcls>",
        "<IgnorePublicAcls>true</IgnorePublicAcls>",
        "<BlockPublicPolicy>true</BlockPublicPolicy>",
        "<RestrictPublicBuckets>true</RestrictPublicBuckets>",
        "</PublicAccessBlockConfiguration>"
    );
    client
        .s3_request_xml(
            region,
            Method::PUT,
            Some(bucket),
            None,
            &[("publicAccessBlock".to_string(), String::new())],
            BODY.as_bytes(),
            Some("application/xml"),
            account_id,
        )
        .await?;
    Ok(())
}

/// Set S3 bucket versioning (`Enabled` or `Suspended`) (`PUT /{bucket}?versioning=`).
pub async fn put_bucket_versioning(
    client: &AwsClient,
    region: &str,
    bucket: &str,
    enabled: bool,
    account_id: Option<&str>,
) -> Result<(), CloudError> {
    let status = if enabled { "Enabled" } else { "Suspended" };
    let body = format!(
        "<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Status>{status}</Status></VersioningConfiguration>"
    );
    client
        .s3_request_xml(
            region,
            Method::PUT,
            Some(bucket),
            None,
            &[("versioning".to_string(), String::new())],
            body.as_bytes(),
            Some("application/xml"),
            account_id,
        )
        .await?;
    Ok(())
}

/// Multi-account AWS S3 storage adapter with posture auditing and dry-run mutations.
pub struct S3StorageAdapter {
    pub client: Arc<AwsClient>,
    pub default_region: String,
    pub concurrency: usize,
}

impl S3StorageAdapter {
    pub fn new(client: Arc<AwsClient>, default_region: impl Into<String>) -> Self {
        let region = default_region.into();
        Self {
            client,
            default_region: if region.is_empty() {
                "us-east-1".to_string()
            } else {
                region
            },
            concurrency: DEFAULT_CONCURRENCY,
        }
    }

    pub fn with_concurrency(mut self, concurrency: usize) -> Self {
        self.concurrency = concurrency.max(1);
        self
    }

    /// Multi-account S3 bucket discovery + posture hydration.
    ///
    /// Bounded by `self.concurrency`; 403/404 on an account or bucket posture call
    /// produces a non-fatal warning and never aborts sibling accounts or buckets.
    pub async fn discover_buckets(
        &self,
        scope: &CloudScopeTree,
    ) -> Result<S3DiscoveryResult, CloudError> {
        let accounts: Vec<String> = if scope.accounts.is_empty() {
            vec![String::new()]
        } else {
            scope.accounts.iter().map(|a| a.id.clone()).collect()
        };

        let sem = Arc::new(Semaphore::new(self.concurrency.max(1)));
        let futs = accounts.iter().map(|acct| {
            let client = Arc::clone(&self.client);
            let default_region = self.default_region.clone();
            let sem = Arc::clone(&sem);
            let acct = acct.clone();
            async move {
                let _permit = sem.acquire_owned().await.expect("semaphore closed");
                let acct_opt = if acct.is_empty() {
                    None
                } else {
                    Some(acct.as_str())
                };
                let summaries = match list_buckets(&client, &default_region, acct_opt).await {
                    Ok(list) => list,
                    Err(e) if is_non_fatal_s3_error(&e) => {
                        let label = if acct.is_empty() {
                            "default"
                        } else {
                            acct.as_str()
                        };
                        let warn = format!("account/{label}: {}", e.message);
                        return Ok((acct, Vec::new(), vec![warn]));
                    }
                    Err(e) => return Err(e),
                };

                let mut rows = Vec::with_capacity(summaries.len());
                let mut warnings = Vec::new();
                for summary in summaries {
                    let location = match get_bucket_location(
                        &client,
                        &default_region,
                        &summary.name,
                        acct_opt,
                    )
                    .await
                    {
                        Ok(loc) => loc,
                        Err(e) if is_non_fatal_s3_error(&e) => {
                            warnings.push(format!("{}: location: {}", summary.name, e.message));
                            default_region.clone()
                        }
                        Err(e) => return Err(e),
                    };

                    let public_access_prevention =
                        match get_public_access_block(&client, &location, &summary.name, acct_opt)
                            .await
                        {
                            Ok(p) => p,
                            Err(e) if is_non_fatal_s3_error(&e) => {
                                warnings.push(format!(
                                    "{}: publicAccessBlock: {}",
                                    summary.name, e.message
                                ));
                                PublicAccessPrevention::Unknown
                            }
                            Err(e) => return Err(e),
                        };

                    let versioning_enabled =
                        match get_bucket_versioning(&client, &location, &summary.name, acct_opt)
                            .await
                        {
                            Ok(v) => Some(v),
                            Err(e) if is_non_fatal_s3_error(&e) => {
                                warnings
                                    .push(format!("{}: versioning: {}", summary.name, e.message));
                                None
                            }
                            Err(e) => return Err(e),
                        };

                    let encryption_kind =
                        match get_bucket_encryption(&client, &location, &summary.name, acct_opt)
                            .await
                        {
                            Ok(enc) => enc,
                            Err(e) if is_non_fatal_s3_error(&e) => {
                                warnings
                                    .push(format!("{}: encryption: {}", summary.name, e.message));
                                EncryptionKind::Unknown
                            }
                            Err(e) => return Err(e),
                        };

                    let bucket = StorageBucket {
                        provider: CloudProvider::Aws,
                        account: acct.clone(),
                        name: summary.name.clone(),
                        location: location.clone(),
                        storage_class: "STANDARD".to_string(),
                        created_at: summary.creation_date.clone(),
                        posture: BucketPosture {
                            public_access_prevention,
                            uniform_access: None,
                            versioning_enabled,
                            encryption_kind,
                            lifecycle_rules: 0,
                            retention_locked: None,
                            soft_delete_seconds: None,
                        },
                        labels: BTreeMap::new(),
                    };
                    let findings = audit_bucket_posture(&bucket);
                    let raw = json!({
                        "bucket": bucket,
                        "findings": findings,
                    });
                    rows.push(S3BucketRow {
                        bucket,
                        findings,
                        raw,
                    });
                }
                Ok((acct, rows, warnings))
            }
        });

        let results = join_all(futs).await;
        let mut out = S3DiscoveryResult::default();
        for w in &scope.warnings {
            out.warnings.push(format!("{}: {}", w.scope, w.message));
        }
        for res in results {
            let (acct, mut rows, mut warns) = res?;
            out.scanned_targets.push(ScanTarget::account_only(acct));
            out.rows.append(&mut rows);
            out.warnings.append(&mut warns);
        }
        out.rows.sort_by(|a, b| {
            a.bucket
                .account
                .cmp(&b.bucket.account)
                .then_with(|| a.bucket.name.cmp(&b.bucket.name))
        });
        Ok(out)
    }

    /// Compute a typed dry-run [`S3MutationPlan`] (sends ZERO write HTTP requests).
    pub async fn plan_s3_mutations(
        &self,
        mutations: &[S3Mutation],
    ) -> Result<S3MutationPlan, CloudError> {
        let mut changes = Vec::with_capacity(mutations.len());
        let mut warnings = Vec::new();

        for mutation in mutations {
            match mutation {
                S3Mutation::UploadObject {
                    account,
                    region,
                    bucket,
                    key,
                    local_path,
                    content_type,
                } => {
                    let resource_id = ResourceId::for_provider(
                        CloudProvider::Aws,
                        "s3",
                        account.as_deref().unwrap_or(""),
                        region,
                        key,
                        format!("arn:aws:s3:::{bucket}/{key}"),
                    );
                    match tokio::fs::metadata(local_path).await {
                        Ok(meta) if meta.is_file() => {
                            let ct = content_type
                                .as_deref()
                                .unwrap_or("application/octet-stream");
                            changes.push(PlannedChange {
                                resource_id,
                                action: "s3.upload_object".to_string(),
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
                            warnings.push(format!("s3://{bucket}/{key}: {reason}"));
                            changes.push(PlannedChange {
                                resource_id,
                                action: "s3.upload_object".to_string(),
                                disposition: ChangeDisposition::NotApplicable { reason },
                                fields: vec![],
                            });
                        }
                        Err(e) => {
                            let reason = format!("cannot stat {}: {e}", local_path.display());
                            warnings.push(format!("s3://{bucket}/{key}: {reason}"));
                            changes.push(PlannedChange {
                                resource_id,
                                action: "s3.upload_object".to_string(),
                                disposition: ChangeDisposition::NotApplicable { reason },
                                fields: vec![],
                            });
                        }
                    }
                }
                S3Mutation::DeleteObject {
                    account,
                    region,
                    bucket,
                    key,
                } => {
                    let resource_id = ResourceId::for_provider(
                        CloudProvider::Aws,
                        "s3",
                        account.as_deref().unwrap_or(""),
                        region,
                        key,
                        format!("arn:aws:s3:::{bucket}/{key}"),
                    );
                    changes.push(PlannedChange {
                        resource_id,
                        action: "s3.delete_object".to_string(),
                        disposition: ChangeDisposition::WillChange,
                        fields: vec![FieldDiff {
                            field: "object".into(),
                            before: format!("s3://{bucket}/{key}"),
                            after: "<deleted>".into(),
                        }],
                    });
                }
                S3Mutation::HardenBucket {
                    account,
                    region,
                    bucket,
                    spec,
                } => {
                    let acct = account.as_deref();
                    let resource_id = ResourceId::for_provider(
                        CloudProvider::Aws,
                        "s3",
                        acct.unwrap_or(""),
                        region,
                        bucket,
                        format!("arn:aws:s3:::{bucket}"),
                    );
                    let mut diffs = Vec::new();
                    if spec.enforce_public_access_prevention {
                        let current =
                            get_public_access_block(&self.client, region, bucket, acct).await?;
                        if current != PublicAccessPrevention::Enforced {
                            diffs.push(FieldDiff {
                                field: "publicAccessBlock".into(),
                                before: current.to_string(),
                                after: "enforced".into(),
                            });
                        }
                    }
                    if spec.enable_versioning {
                        let enabled =
                            get_bucket_versioning(&self.client, region, bucket, acct).await?;
                        if !enabled {
                            diffs.push(FieldDiff {
                                field: "versioning".into(),
                                before: "disabled".into(),
                                after: "Enabled".into(),
                            });
                        }
                    }
                    let disposition = if diffs.is_empty() {
                        ChangeDisposition::Unchanged
                    } else {
                        ChangeDisposition::WillChange
                    };
                    changes.push(PlannedChange {
                        resource_id,
                        action: "s3.harden_bucket".to_string(),
                        disposition,
                        fields: diffs,
                    });
                }
            }
        }

        Ok(S3MutationPlan {
            mutations: mutations.to_vec(),
            changes,
            warnings,
        })
    }

    /// Execute (or dry-run) an [`S3MutationPlan`].
    ///
    /// When `opts.dry_run` is true, sends ZERO write HTTP requests.
    pub async fn apply_s3_mutations(
        &self,
        plan: &S3MutationPlan,
        opts: ApplyOptions,
    ) -> Result<BatchMutationReport, CloudError> {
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
                service: "aws.s3".into(),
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

        let to_apply: Vec<(usize, S3Mutation, PlannedChange)> = plan
            .mutations
            .iter()
            .zip(plan.changes.iter())
            .enumerate()
            .filter(|(_, (_, ch))| ch.disposition == ChangeDisposition::WillChange)
            .map(|(i, (m, ch))| (i, m.clone(), ch.clone()))
            .collect();

        let outcomes: BTreeMap<usize, (Result<Value, CloudError>, f64)> = stream::iter(to_apply)
            .map(|(idx, mutation, change)| {
                let client = Arc::clone(&self.client);
                async move {
                    let item_start = Instant::now();
                    let res = match &mutation {
                        S3Mutation::UploadObject {
                            account,
                            region,
                            bucket,
                            key,
                            local_path,
                            content_type,
                        } => upload_object_from_file(
                            &client,
                            region,
                            bucket,
                            key,
                            local_path,
                            content_type.as_deref(),
                            account.as_deref(),
                        )
                        .await
                        .map(|etag| json!({"etag": etag})),
                        S3Mutation::DeleteObject {
                            account,
                            region,
                            bucket,
                            key,
                        } => delete_object(&client, region, bucket, key, account.as_deref())
                            .await
                            .map(|()| json!({"deleted": format!("s3://{bucket}/{key}")})),
                        S3Mutation::HardenBucket {
                            account,
                            region,
                            bucket,
                            ..
                        } => {
                            let need_pab =
                                change.fields.iter().any(|f| f.field == "publicAccessBlock");
                            let need_ver = change.fields.iter().any(|f| f.field == "versioning");
                            let mut applied = Vec::new();
                            let mut outcome: Result<(), CloudError> = Ok(());
                            if need_pab {
                                outcome = put_public_access_block(
                                    &client,
                                    region,
                                    bucket,
                                    account.as_deref(),
                                )
                                .await;
                                if outcome.is_ok() {
                                    applied.push("publicAccessBlock");
                                }
                            }
                            if outcome.is_ok() && need_ver {
                                outcome = put_bucket_versioning(
                                    &client,
                                    region,
                                    bucket,
                                    true,
                                    account.as_deref(),
                                )
                                .await;
                                if outcome.is_ok() {
                                    applied.push("versioning");
                                }
                            }
                            outcome.map(|()| json!({"hardened": applied}))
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
            service: "aws.s3".into(),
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

fn is_non_fatal_s3_error(err: &CloudError) -> bool {
    err.is_permission_denied() || err.is_not_found() || err.is_api_disabled()
}

fn child_text(node: roxmltree::Node<'_, '_>, tag: &str) -> String {
    node.children()
        .find(|n| n.has_tag_name(tag))
        .and_then(|n| n.text())
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AwsAuthConfig, AwsCredentialProvider, AwsCredentials};
    use crate::client::sign_s3_v4;
    use crate::sigv4::sha256_hex;
    use kctl_cloud::AccountNode;
    use kctl_cloud::retry::RetrySchedule;
    use tempfile::tempdir;
    use wiremock::matchers::{body_string, header, header_exists, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn test_client(uri: &str) -> Arc<AwsClient> {
        kctl_cloud::http_pool::ensure_crypto_provider();
        let http = reqwest::Client::new();
        let auth = Arc::new(AwsCredentialProvider::new(
            http.clone(),
            AwsAuthConfig {
                static_creds: Some(AwsCredentials {
                    access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
                    secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
                    session_token: Some("demo-session-token".into()),
                }),
                ..AwsAuthConfig::default()
            },
        ));
        Arc::new(
            AwsClient::from_parts(http, auth)
                .with_retry_schedule(RetrySchedule::fast_for_tests(1))
                .with_endpoint_override("s3", uri),
        )
    }

    fn account_node(id: &str) -> AccountNode {
        AccountNode {
            id: id.into(),
            aliases: vec![],
            display_name: id.into(),
            ancestry_path: vec![],
            ancestry_ids: vec![],
            tags: BTreeMap::new(),
            inferred_mode: None,
            status: "ACTIVE".into(),
            provider_data: Value::Null,
        }
    }

    #[test]
    fn sigv4_s3_includes_content_sha256_and_supports_unsigned_payload() {
        let empty_hash = sha256_hex(b"");
        let buffered = sign_s3_v4(
            "GET",
            "/demo-bucket",
            "list-type=2",
            &[("host".into(), "s3.us-east-1.amazonaws.com".into())],
            &empty_hash,
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            None,
            "us-east-1",
            "20260101T000000Z",
        );
        assert_eq!(buffered.content_sha256, empty_hash);
        assert!(buffered.signed_headers.contains("x-amz-content-sha256"));
        assert!(
            buffered
                .authorization
                .contains("/20260101/us-east-1/s3/aws4_request")
        );

        let streaming = sign_s3_v4(
            "PUT",
            "/demo-bucket/blob.bin",
            "",
            &[
                ("host".into(), "s3.us-east-1.amazonaws.com".into()),
                ("content-type".into(), "application/octet-stream".into()),
            ],
            "UNSIGNED-PAYLOAD",
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            Some("tok-123"),
            "us-east-1",
            "20260101T000000Z",
        );
        assert_eq!(streaming.content_sha256, "UNSIGNED-PAYLOAD");
        assert!(streaming.signed_headers.contains("x-amz-content-sha256"));
        assert!(streaming.signed_headers.contains("x-amz-security-token"));
        assert_eq!(streaming.signature.len(), 64);
    }

    #[tokio::test]
    async fn list_buckets_and_posture_with_404_defaults() {
        let server = MockServer::start().await;
        let empty_sha = sha256_hex(b"");
        Mock::given(method("GET"))
            .and(path("/"))
            .and(header("x-amz-content-sha256", empty_sha.as_str()))
            .and(header_exists("authorization"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Buckets>
    <Bucket><Name>demo-open-s3</Name><CreationDate>2026-01-01T00:00:00Z</CreationDate></Bucket>
    <Bucket><Name>demo-locked-s3</Name><CreationDate>2026-01-02T00:00:00Z</CreationDate></Bucket>
  </Buckets>
</ListAllMyBucketsResult>"#,
            ))
            .mount(&server)
            .await;

        // demo-open-s3: empty LocationConstraint (us-east-1), 404 PAB -> Disabled, no versioning, 404 encryption -> CloudManaged
        Mock::given(method("GET"))
            .and(path("/demo-open-s3"))
            .and(query_param("location", ""))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>"#,
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/demo-open-s3"))
            .and(query_param("publicAccessBlock", ""))
            .respond_with(ResponseTemplate::new(404).set_body_string(
                r#"<Error><Code>NoSuchPublicAccessBlockConfiguration</Code><Message>not found</Message></Error>"#,
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/demo-open-s3"))
            .and(query_param("versioning", ""))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>"#,
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/demo-open-s3"))
            .and(query_param("encryption", ""))
            .respond_with(ResponseTemplate::new(404).set_body_string(
                r#"<Error><Code>ServerSideEncryptionConfigurationNotFoundError</Code><Message>not found</Message></Error>"#,
            ))
            .mount(&server)
            .await;

        // demo-locked-s3: us-west-2, Enforced PAB, Enabled versioning, KMS encryption
        Mock::given(method("GET"))
            .and(path("/demo-locked-s3"))
            .and(query_param("location", ""))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">us-west-2</LocationConstraint>"#,
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/demo-locked-s3"))
            .and(query_param("publicAccessBlock", ""))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<PublicAccessBlockConfiguration>
  <BlockPublicAcls>true</BlockPublicAcls>
  <IgnorePublicAcls>true</IgnorePublicAcls>
  <BlockPublicPolicy>true</BlockPublicPolicy>
  <RestrictPublicBuckets>true</RestrictPublicBuckets>
</PublicAccessBlockConfiguration>"#,
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/demo-locked-s3"))
            .and(query_param("versioning", ""))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>"#,
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/demo-locked-s3"))
            .and(query_param("encryption", ""))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault>
  <SSEAlgorithm>aws:kms</SSEAlgorithm>
  <KMSMasterKeyID>arn:aws:kms:us-west-2:111122223333:key/demo</KMSMasterKeyID>
</ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>"#,
            ))
            .mount(&server)
            .await;

        let client = test_client(&server.uri());
        let adapter = S3StorageAdapter::new(client, "us-east-1");
        let scope = CloudScopeTree {
            provider: Some(CloudProvider::Aws),
            accounts: vec![account_node("111122223333")],
            ..CloudScopeTree::default()
        };
        let res = adapter.discover_buckets(&scope).await.unwrap();
        assert_eq!(res.rows.len(), 2);

        let locked = res
            .rows
            .iter()
            .find(|r| r.bucket.name == "demo-locked-s3")
            .unwrap();
        assert_eq!(locked.bucket.location, "us-west-2");
        assert_eq!(
            locked.bucket.posture.public_access_prevention,
            PublicAccessPrevention::Enforced
        );
        assert_eq!(locked.bucket.posture.versioning_enabled, Some(true));
        assert!(locked.bucket.posture.encryption_kind.is_cmek());
        assert!(locked.findings.is_empty());

        let open = res
            .rows
            .iter()
            .find(|r| r.bucket.name == "demo-open-s3")
            .unwrap();
        assert_eq!(open.bucket.location, "us-east-1");
        assert_eq!(
            open.bucket.posture.public_access_prevention,
            PublicAccessPrevention::Disabled
        );
        assert_eq!(open.bucket.posture.versioning_enabled, Some(false));
        assert_eq!(
            open.bucket.posture.encryption_kind,
            EncryptionKind::CloudManaged
        );
        // High (PAB) + Low (versioning) + Info (no CMEK); uniform_access is None on S3
        assert_eq!(open.findings.len(), 3);
    }

    #[tokio::test]
    async fn list_objects_v2_pagination_preview_and_streaming_io() {
        let server = MockServer::start().await;
        let dir = tempdir().unwrap();

        // ListObjectsV2 page 1
        Mock::given(method("GET"))
            .and(path("/demo-s3"))
            .and(query_param("list-type", "2"))
            .and(query_param("delimiter", "/"))
            .and(query_param("max-keys", "1"))
            .and(query_param("prefix", "logs/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>next-tok-2</NextContinuationToken>
  <CommonPrefixes><Prefix>logs/2026/</Prefix></CommonPrefixes>
  <Contents>
    <Key>logs/a.txt</Key>
    <LastModified>2026-01-01T00:00:00.000Z</LastModified>
    <ETag>"abc123"</ETag>
    <Size>42</Size>
    <StorageClass>STANDARD</StorageClass>
  </Contents>
</ListBucketResult>"#,
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;

        // ListObjectsV2 page 2
        Mock::given(method("GET"))
            .and(path("/demo-s3"))
            .and(query_param("continuation-token", "next-tok-2"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <IsTruncated>false</IsTruncated>
  <Contents><Key>logs/b.txt</Key><Size>10</Size></Contents>
</ListBucketResult>"#,
            ))
            .expect(1)
            .mount(&server)
            .await;

        // Ranged preview: 206, 200, 416
        Mock::given(method("GET"))
            .and(path("/demo-s3/logs/big.txt"))
            .and(header("range", "bytes=0-7"))
            .respond_with(
                ResponseTemplate::new(206)
                    .insert_header("content-type", "text/plain")
                    .insert_header("content-range", "bytes 0-7/100")
                    .set_body_string("12345678"),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/demo-s3/logs/empty.txt"))
            .respond_with(ResponseTemplate::new(416).insert_header("content-range", "bytes */0"))
            .expect(1)
            .mount(&server)
            .await;

        // Streaming download
        let dl_payload = "s3-stream-chunk-".repeat(128);
        Mock::given(method("GET"))
            .and(path("/demo-s3/archive/file.txt"))
            .respond_with(ResponseTemplate::new(200).set_body_string(dl_payload.clone()))
            .expect(1)
            .mount(&server)
            .await;

        // Streaming upload MUST send x-amz-content-sha256: UNSIGNED-PAYLOAD
        Mock::given(method("PUT"))
            .and(path("/demo-s3/uploads/new.txt"))
            .and(header("x-amz-content-sha256", "UNSIGNED-PAYLOAD"))
            .and(header("content-type", "text/plain"))
            .and(body_string("hello s3 streaming upload"))
            .respond_with(ResponseTemplate::new(200).insert_header("etag", "\"etag999\""))
            .expect(1)
            .mount(&server)
            .await;

        let client = test_client(&server.uri());
        let p1 = list_objects_v2(&client, "us-east-1", "demo-s3", "logs/", None, 1, None)
            .await
            .unwrap();
        assert!(p1.truncated);
        assert_eq!(p1.next_page_token.as_deref(), Some("next-tok-2"));
        assert_eq!(p1.prefixes, vec!["logs/2026/"]);
        assert_eq!(p1.objects[0].etag.as_deref(), Some("abc123"));

        let p2 = list_objects_v2(
            &client,
            "us-east-1",
            "demo-s3",
            "logs/",
            p1.next_page_token.as_deref(),
            1,
            None,
        )
        .await
        .unwrap();
        assert!(!p2.truncated);
        assert_eq!(p2.objects[0].key, "logs/b.txt");

        let prev = preview_object(&client, "us-east-1", "demo-s3", "logs/big.txt", 8, None)
            .await
            .unwrap();
        assert_eq!(prev.bytes, b"12345678");
        assert_eq!(prev.total_size, Some(100));
        assert!(prev.truncated);

        let empty = preview_object(&client, "us-east-1", "demo-s3", "logs/empty.txt", 64, None)
            .await
            .unwrap();
        assert!(empty.bytes.is_empty());
        assert_eq!(empty.total_size, Some(0));
        assert!(!empty.truncated);

        let dest = dir.path().join("out/file.txt");
        let written = download_object_to_file(
            &client,
            "us-east-1",
            "demo-s3",
            "archive/file.txt",
            &dest,
            None,
        )
        .await
        .unwrap();
        assert_eq!(written, dl_payload.len() as u64);
        assert_eq!(tokio::fs::read_to_string(&dest).await.unwrap(), dl_payload);

        let src = dir.path().join("upload.txt");
        tokio::fs::write(&src, "hello s3 streaming upload")
            .await
            .unwrap();
        let etag = upload_object_from_file(
            &client,
            "us-east-1",
            "demo-s3",
            "uploads/new.txt",
            &src,
            Some("text/plain"),
            None,
        )
        .await
        .unwrap();
        assert_eq!(etag.as_deref(), Some("etag999"));
    }

    #[tokio::test]
    async fn s3_dry_run_sends_zero_writes_and_apply_hardens_and_deletes() {
        let server = MockServer::start().await;

        // Planning reads for demo-open-s3 (needs PAB + versioning)
        Mock::given(method("GET"))
            .and(path("/demo-open-s3"))
            .and(query_param("publicAccessBlock", ""))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/demo-open-s3"))
            .and(query_param("versioning", ""))
            .respond_with(
                ResponseTemplate::new(200).set_body_string(r#"<VersioningConfiguration/>"#),
            )
            .expect(1)
            .mount(&server)
            .await;

        // Planning reads for demo-hardened-s3 (already hardened -> Unchanged)
        Mock::given(method("GET"))
            .and(path("/demo-hardened-s3"))
            .and(query_param("publicAccessBlock", ""))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<PublicAccessBlockConfiguration>
  <BlockPublicAcls>true</BlockPublicAcls><IgnorePublicAcls>true</IgnorePublicAcls>
  <BlockPublicPolicy>true</BlockPublicPolicy><RestrictPublicBuckets>true</RestrictPublicBuckets>
</PublicAccessBlockConfiguration>"#,
            ))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/demo-hardened-s3"))
            .and(query_param("versioning", ""))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>"#,
            ))
            .expect(1)
            .mount(&server)
            .await;

        let client = test_client(&server.uri());
        let adapter = S3StorageAdapter::new(client, "us-east-1");
        let mutations = vec![
            S3Mutation::HardenBucket {
                account: Some("111122223333".into()),
                region: "us-east-1".into(),
                bucket: "demo-open-s3".into(),
                spec: BucketHardeningSpec::recommended(),
            },
            S3Mutation::HardenBucket {
                account: Some("111122223333".into()),
                region: "us-east-1".into(),
                bucket: "demo-hardened-s3".into(),
                spec: BucketHardeningSpec::recommended(),
            },
            S3Mutation::DeleteObject {
                account: Some("111122223333".into()),
                region: "us-east-1".into(),
                bucket: "demo-open-s3".into(),
                key: "stale.log".into(),
            },
        ];

        let plan = adapter.plan_s3_mutations(&mutations).await.unwrap();
        assert_eq!(plan.changes[0].disposition, ChangeDisposition::WillChange);
        assert_eq!(plan.changes[1].disposition, ChangeDisposition::Unchanged);
        assert_eq!(plan.changes[2].disposition, ChangeDisposition::WillChange);

        // Dry-run MUST send zero write HTTP requests
        let dry = adapter
            .apply_s3_mutations(
                &plan,
                ApplyOptions {
                    dry_run: true,
                    ..ApplyOptions::default()
                },
            )
            .await
            .unwrap();
        assert!(dry.dry_run);
        assert_eq!(dry.counts.get("will_change"), Some(&2));
        assert_eq!(dry.counts.get("unchanged"), Some(&1));

        // Mount live write mocks
        Mock::given(method("PUT"))
            .and(path("/demo-open-s3"))
            .and(query_param("publicAccessBlock", ""))
            .and(header_exists("x-amz-content-sha256"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/demo-open-s3"))
            .and(query_param("versioning", ""))
            .and(header_exists("x-amz-content-sha256"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/demo-open-s3/stale.log"))
            .and(header_exists("x-amz-content-sha256"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/demo-hardened-s3"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let live = adapter
            .apply_s3_mutations(
                &plan,
                ApplyOptions {
                    dry_run: false,
                    ..ApplyOptions::default()
                },
            )
            .await
            .unwrap();
        assert!(!live.dry_run);
        assert_eq!(live.counts.get("applied"), Some(&2));
        assert_eq!(live.counts.get("skipped"), Some(&1));
    }
}
