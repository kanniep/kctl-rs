//! Cloud Storage JSON API: bucket listing & posture metadata, paginated
//! folder-aware object browsing, bounded ranged previews, streaming file
//! download/upload, object delete, and bucket hardening patches.

use std::collections::BTreeMap;
use std::path::Path;

use kctl_cloud::CloudProvider;
use kctl_cloud::storage::{
    BucketPosture, EncryptionKind, ObjectListingPage, ObjectPreview, PublicAccessPrevention,
    StorageBucket, StorageObject, parse_content_range_total,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::AsyncWriteExt;

use crate::client::{GcpClient, RequestOpts};
use crate::error::GcpApiError;

/// Cloud Storage API base (override with `KCTL_STORAGE_ENDPOINT` for tests).
pub fn storage_api_base() -> String {
    std::env::var("KCTL_STORAGE_ENDPOINT")
        .unwrap_or_else(|_| "https://storage.googleapis.com".into())
}

/// A storage bucket (basic metadata; preserved for backward compatibility).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bucket {
    pub name: String,
    pub location: String,
    pub storage_class: String,
    pub time_created: String,
}

/// Detailed GCS bucket including security/lifecycle posture and labels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RichBucket {
    pub basic: Bucket,
    pub project: String,
    pub posture: BucketPosture,
    pub labels: BTreeMap<String, String>,
}

impl RichBucket {
    /// Convert into the provider-neutral [`StorageBucket`] model.
    pub fn into_storage_bucket(self) -> StorageBucket {
        StorageBucket {
            provider: CloudProvider::Gcp,
            account: self.project,
            name: self.basic.name,
            location: self.basic.location,
            storage_class: self.basic.storage_class,
            created_at: self.basic.time_created,
            posture: self.posture,
            labels: self.labels,
        }
    }

    /// Borrowed conversion into the provider-neutral [`StorageBucket`] model.
    pub fn to_storage_bucket(&self) -> StorageBucket {
        self.clone().into_storage_bucket()
    }
}

fn parse_bucket(v: &Value) -> Bucket {
    Bucket {
        name: v["name"].as_str().unwrap_or("").to_string(),
        location: v["location"].as_str().unwrap_or("").to_string(),
        storage_class: v["storageClass"].as_str().unwrap_or("").to_string(),
        time_created: v["timeCreated"].as_str().unwrap_or("").to_string(),
    }
}

/// Parse detailed GCS bucket JSON into [`RichBucket`].
pub fn parse_rich_bucket(v: &Value, project_hint: &str) -> RichBucket {
    let basic = parse_bucket(v);
    let project = if !project_hint.is_empty() {
        project_hint.to_string()
    } else {
        v["projectNumber"].as_str().unwrap_or("").to_string()
    };

    let iam = v.get("iamConfiguration");
    let uniform_access = iam
        .and_then(|c| c.get("uniformBucketLevelAccess"))
        .and_then(|u| u.get("enabled"))
        .and_then(Value::as_bool);

    let public_access_prevention = match iam
        .and_then(|c| c.get("publicAccessPrevention"))
        .and_then(Value::as_str)
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("enforced") => PublicAccessPrevention::Enforced,
        Some("inherited") => PublicAccessPrevention::Inherited,
        Some("unspecified") | None => PublicAccessPrevention::Unknown,
        Some(_) => PublicAccessPrevention::Unknown,
    };

    let versioning_enabled = Some(
        v.get("versioning")
            .and_then(|ver| ver.get("enabled"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
    );

    let encryption_kind = match v
        .get("encryption")
        .and_then(|e| e.get("defaultKmsKeyName"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(key_id) => EncryptionKind::CustomerManaged {
            key_id: key_id.to_string(),
        },
        None => EncryptionKind::CloudManaged,
    };

    let lifecycle_rules = v
        .get("lifecycle")
        .and_then(|l| l.get("rule"))
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);

    let retention_locked = v
        .get("retentionPolicy")
        .map(|rp| rp.get("isLocked").and_then(Value::as_bool).unwrap_or(false));

    let soft_delete_seconds = v
        .get("softDeletePolicy")
        .and_then(|sd| sd.get("retentionDurationSeconds"))
        .and_then(|n| {
            n.as_u64()
                .or_else(|| n.as_str().and_then(|s| s.parse::<u64>().ok()))
        });

    let labels = v
        .get("labels")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, val)| val.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default();

    RichBucket {
        basic,
        project,
        posture: BucketPosture {
            public_access_prevention,
            uniform_access,
            versioning_enabled,
            encryption_kind,
            lifecycle_rules,
            retention_locked,
            soft_delete_seconds,
        },
        labels,
    }
}

/// List buckets in a project (basic metadata).
pub async fn list_buckets(
    client: &GcpClient,
    base: &str,
    project: &str,
) -> Result<Vec<Bucket>, GcpApiError> {
    let url = format!("{}/storage/v1/b", base.trim_end_matches('/'));
    let params = vec![("project".to_string(), project.to_string())];
    let raws = client.list_all(&url, "items", params, 500, false).await?;
    Ok(raws.iter().map(parse_bucket).collect())
}

/// List buckets in a project with full posture metadata and labels.
pub async fn list_buckets_detailed(
    client: &GcpClient,
    base: &str,
    project: &str,
) -> Result<Vec<RichBucket>, GcpApiError> {
    let url = format!("{}/storage/v1/b", base.trim_end_matches('/'));
    let params = vec![("project".to_string(), project.to_string())];
    let raws = client.list_all(&url, "items", params, 500, false).await?;
    Ok(raws.iter().map(|v| parse_rich_bucket(v, project)).collect())
}

/// Fetch detailed posture metadata for a single bucket.
pub async fn get_bucket_detailed(
    client: &GcpClient,
    base: &str,
    bucket: &str,
) -> Result<RichBucket, GcpApiError> {
    let url = format!(
        "{}/storage/v1/b/{}",
        base.trim_end_matches('/'),
        percent_encode(bucket)
    );
    let v = client
        .request(reqwest::Method::GET, &url, RequestOpts::default())
        .await?;
    Ok(parse_rich_bucket(&v, ""))
}

/// An object (file) in a bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcsObject {
    pub name: String,
    pub size: u64,
    pub updated: String,
    pub content_type: String,
}

fn parse_object(v: &Value) -> GcsObject {
    GcsObject {
        name: v["name"].as_str().unwrap_or("").to_string(),
        size: v["size"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .or_else(|| v["size"].as_u64())
            .unwrap_or(0),
        updated: v["updated"].as_str().unwrap_or("").to_string(),
        content_type: v["contentType"].as_str().unwrap_or("").to_string(),
    }
}

fn parse_storage_object(bucket: &str, v: &Value) -> StorageObject {
    let basic = parse_object(v);
    StorageObject {
        bucket: bucket.to_string(),
        key: basic.name,
        size: basic.size,
        updated: basic.updated,
        content_type: basic.content_type,
        etag: v["etag"].as_str().map(String::from),
        generation: v["generation"]
            .as_str()
            .map(String::from)
            .or_else(|| v["generation"].as_u64().map(|n| n.to_string())),
        storage_class: v["storageClass"].as_str().map(String::from),
    }
}

/// A folder-aware object listing: `prefixes` are sub-folders (delimiter `/`),
/// `objects` are the files at this level.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcsListing {
    pub prefixes: Vec<String>,
    pub objects: Vec<GcsObject>,
}

/// List one level of a bucket (folders + files) under `prefix`.
pub async fn list_objects(
    client: &GcpClient,
    base: &str,
    bucket: &str,
    prefix: &str,
) -> Result<GcsListing, GcpApiError> {
    let url = format!(
        "{}/storage/v1/b/{}/o",
        base.trim_end_matches('/'),
        percent_encode(bucket)
    );
    let mut params = vec![
        ("delimiter".to_string(), "/".to_string()),
        ("maxResults".to_string(), "1000".to_string()),
    ];
    if !prefix.is_empty() {
        params.push(("prefix".to_string(), prefix.to_string()));
    }
    let v = client
        .request(
            reqwest::Method::GET,
            &url,
            RequestOpts {
                params,
                body: None,
                quota: false,
                timeout: None,
            },
        )
        .await?;
    let prefixes = v["prefixes"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let objects = v["items"]
        .as_array()
        .map(|a| a.iter().map(parse_object).collect())
        .unwrap_or_default();
    Ok(GcsListing { prefixes, objects })
}

/// Paginated folder-aware object listing returning the neutral [`ObjectListingPage`].
pub async fn list_objects_page(
    client: &GcpClient,
    base: &str,
    bucket: &str,
    prefix: &str,
    page_token: Option<&str>,
    max_results: u32,
) -> Result<ObjectListingPage, GcpApiError> {
    let url = format!(
        "{}/storage/v1/b/{}/o",
        base.trim_end_matches('/'),
        percent_encode(bucket)
    );
    let mut params = vec![
        ("delimiter".to_string(), "/".to_string()),
        ("maxResults".to_string(), max_results.max(1).to_string()),
    ];
    if !prefix.is_empty() {
        params.push(("prefix".to_string(), prefix.to_string()));
    }
    if let Some(tok) = page_token.filter(|t| !t.is_empty()) {
        params.push(("pageToken".to_string(), tok.to_string()));
    }
    let v = client
        .request(
            reqwest::Method::GET,
            &url,
            RequestOpts {
                params,
                body: None,
                quota: false,
                timeout: None,
            },
        )
        .await?;
    let prefixes = v["prefixes"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let objects = v["items"]
        .as_array()
        .map(|a| a.iter().map(|o| parse_storage_object(bucket, o)).collect())
        .unwrap_or_default();
    let next_page_token = v["nextPageToken"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(String::from);
    let truncated = next_page_token.is_some();
    Ok(ObjectListingPage {
        prefixes,
        objects,
        next_page_token,
        truncated,
    })
}

/// Download an object's media bytes (`?alt=media`). Kept for backward compatibility.
pub async fn download_object(
    client: &GcpClient,
    base: &str,
    bucket: &str,
    object: &str,
) -> Result<Vec<u8>, GcpApiError> {
    let url = format!(
        "{}/storage/v1/b/{}/o/{}",
        base.trim_end_matches('/'),
        percent_encode(bucket),
        percent_encode(object)
    );
    client
        .request_bytes(
            reqwest::Method::GET,
            &url,
            RequestOpts {
                params: vec![("alt".to_string(), "media".to_string())],
                body: None,
                quota: false,
                timeout: None,
            },
        )
        .await
}

/// Bounded ranged object preview (`Range: bytes=0-{max-1}`).
///
/// Handles:
/// - `206 Partial Content` (extracting total size from `Content-Range`)
/// - `200 OK` (capping streamed read at `max_bytes` so huge objects never OOM)
/// - `416 Range Not Satisfiable` (empty 0-byte objects)
pub async fn preview_object(
    client: &GcpClient,
    base: &str,
    bucket: &str,
    object: &str,
    max_bytes: u64,
) -> Result<ObjectPreview, GcpApiError> {
    if max_bytes == 0 {
        return Ok(ObjectPreview::from_bytes(
            bucket,
            object,
            Vec::new(),
            None,
            false,
            "",
        ));
    }
    let url = format!(
        "{}/storage/v1/b/{}/o/{}",
        base.trim_end_matches('/'),
        percent_encode(bucket),
        percent_encode(object)
    );
    let range_header = format!("bytes=0-{}", max_bytes - 1);
    let mut resp = client
        .request_stream(
            reqwest::Method::GET,
            &url,
            RequestOpts::default().with_param("alt", "media"),
            &[("Range".to_string(), range_header)],
            &[416],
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
            object,
            Vec::new(),
            content_range_total.or(Some(0)),
            false,
            content_type,
        ));
    }

    let limit = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    let mut buf = Vec::with_capacity(limit.min(64 * 1024));
    let mut hit_cap = false;
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| GcpApiError::transport(format!("read preview chunk: {e}")))?
    {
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
        object,
        buf,
        total_size,
        truncated,
        content_type,
    ))
}

/// True streaming download to a local file (never buffers the full object in RAM).
pub async fn download_object_to_file(
    client: &GcpClient,
    base: &str,
    bucket: &str,
    object: &str,
    dest: &Path,
) -> Result<u64, GcpApiError> {
    let url = format!(
        "{}/storage/v1/b/{}/o/{}",
        base.trim_end_matches('/'),
        percent_encode(bucket),
        percent_encode(object)
    );
    let mut resp = client
        .request_stream(
            reqwest::Method::GET,
            &url,
            RequestOpts::default()
                .with_param("alt", "media")
                .with_timeout(std::time::Duration::from_secs(300)),
            &[],
            &[],
        )
        .await?;

    if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        tokio::fs::create_dir_all(parent).await.map_err(|e| {
            GcpApiError::transport(format!("create parent dir {}: {e}", parent.display()))
        })?;
    }
    let mut file = tokio::fs::File::create(dest)
        .await
        .map_err(|e| GcpApiError::transport(format!("create {}: {e}", dest.display())))?;
    let mut written: u64 = 0;
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| GcpApiError::transport(format!("read download chunk: {e}")))?
    {
        file.write_all(&chunk)
            .await
            .map_err(|e| GcpApiError::transport(format!("write {}: {e}", dest.display())))?;
        written += chunk.len() as u64;
    }
    file.flush()
        .await
        .map_err(|e| GcpApiError::transport(format!("flush {}: {e}", dest.display())))?;
    Ok(written)
}

/// Streaming upload of a local file via `/upload/storage/v1/b/{bucket}/o?uploadType=media&name=...`.
pub async fn upload_object_from_file(
    client: &GcpClient,
    base: &str,
    bucket: &str,
    object: &str,
    src: &Path,
    content_type: Option<&str>,
) -> Result<GcsObject, GcpApiError> {
    let url = format!(
        "{}/upload/storage/v1/b/{}/o",
        base.trim_end_matches('/'),
        percent_encode(bucket)
    );
    let ct = content_type.unwrap_or("application/octet-stream");
    let opts = RequestOpts::default()
        .with_param("uploadType", "media")
        .with_param("name", object);
    let v = client
        .upload_file(reqwest::Method::POST, &url, opts, src, ct)
        .await?;
    Ok(parse_object(&v))
}

/// Delete an object, optionally guarded by `ifGenerationMatch`.
pub async fn delete_object(
    client: &GcpClient,
    base: &str,
    bucket: &str,
    object: &str,
    if_generation_match: Option<&str>,
) -> Result<(), GcpApiError> {
    let url = format!(
        "{}/storage/v1/b/{}/o/{}",
        base.trim_end_matches('/'),
        percent_encode(bucket),
        percent_encode(object)
    );
    let mut opts = RequestOpts::default();
    if let Some(generation) = if_generation_match.filter(|s| !s.is_empty()) {
        opts = opts.with_param("ifGenerationMatch", generation);
    }
    client.request(reqwest::Method::DELETE, &url, opts).await?;
    Ok(())
}

/// Patch bucket metadata/posture (`PATCH /storage/v1/b/{bucket}`).
pub async fn patch_bucket(
    client: &GcpClient,
    base: &str,
    bucket: &str,
    patch: &Value,
) -> Result<RichBucket, GcpApiError> {
    let url = format!(
        "{}/storage/v1/b/{}",
        base.trim_end_matches('/'),
        percent_encode(bucket)
    );
    let v = client
        .request(
            reqwest::Method::PATCH,
            &url,
            RequestOpts::default().with_body(patch.clone()),
        )
        .await?;
    Ok(parse_rich_bucket(&v, ""))
}

/// Percent-encode an object name for use as a URL path segment.
fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_encode_object_names() {
        assert_eq!(percent_encode("readme.txt"), "readme.txt");
        assert_eq!(percent_encode("logs/a b.txt"), "logs%2Fa%20b.txt");
        assert_eq!(percent_encode("a+b=c"), "a%2Bb%3Dc");
    }

    #[test]
    fn parse_rich_bucket_extracts_full_posture_and_labels() {
        let raw = serde_json::json!({
            "name": "demo-data-bucket",
            "location": "US",
            "storageClass": "STANDARD",
            "timeCreated": "2026-01-02T03:04:05Z",
            "iamConfiguration": {
                "uniformBucketLevelAccess": {"enabled": true},
                "publicAccessPrevention": "enforced"
            },
            "versioning": {"enabled": true},
            "encryption": {"defaultKmsKeyName": "projects/demo-proj/locations/us/keyRings/r/cryptoKeys/k"},
            "lifecycle": {"rule": [{"action": {"type": "Delete"}}, {"action": {"type": "SetStorageClass"}}]},
            "retentionPolicy": {"isLocked": true},
            "softDeletePolicy": {"retentionDurationSeconds": "604800"},
            "labels": {"env": "demo", "tier": "gold"}
        });
        let rb = parse_rich_bucket(&raw, "demo-proj");
        assert_eq!(rb.project, "demo-proj");
        assert_eq!(rb.basic.name, "demo-data-bucket");
        assert_eq!(
            rb.posture.public_access_prevention,
            PublicAccessPrevention::Enforced
        );
        assert_eq!(rb.posture.uniform_access, Some(true));
        assert_eq!(rb.posture.versioning_enabled, Some(true));
        assert!(rb.posture.encryption_kind.is_cmek());
        assert_eq!(rb.posture.lifecycle_rules, 2);
        assert_eq!(rb.posture.retention_locked, Some(true));
        assert_eq!(rb.posture.soft_delete_seconds, Some(604800));
        assert_eq!(rb.labels.get("env").map(String::as_str), Some("demo"));
    }
}
