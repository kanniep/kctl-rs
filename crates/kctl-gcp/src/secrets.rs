//! GCP Secret Manager v1 REST transport.
//!
//! Metadata operations (`list_secrets`, `get_secret`, `list_versions`, `get_version`)
//! never touch secret payload bytes. Only explicit [`access_secret_version`] calls the
//! `:access` endpoint, returning a [`SecretPayload`] whose `Debug` implementation
//! always redacts raw bytes as `"[REDACTED]"`.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::client::{GcpClient, RequestOpts};
use crate::error::GcpApiError;

const DEFAULT_SECRETMANAGER_BASE: &str = "https://secretmanager.googleapis.com";
const DEFAULT_PAGE_SIZE: u32 = 200;
const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(60);

/// Secret Manager v1 API base URL (`KCTL_SECRETMANAGER_ENDPOINT` override for tests/emulators).
pub fn secretmanager_api_base() -> String {
    resolve_api_base(std::env::var("KCTL_SECRETMANAGER_ENDPOINT").ok().as_deref())
}

fn resolve_api_base(override_val: Option<&str>) -> String {
    match override_val.map(|v| v.trim().trim_end_matches('/')) {
        Some(v) if !v.is_empty() => v.to_string(),
        _ => DEFAULT_SECRETMANAGER_BASE.to_string(),
    }
}

/// Lifecycle state of a Secret Manager secret version.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SecretVersionState {
    Enabled,
    Disabled,
    Destroyed,
    #[default]
    Unknown,
}

impl SecretVersionState {
    /// Parse a GCP Secret Manager version state string.
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_uppercase().as_str() {
            "ENABLED" => Self::Enabled,
            "DISABLED" => Self::Disabled,
            "DESTROYED" => Self::Destroyed,
            _ => Self::Unknown,
        }
    }

    /// Canonical GCP uppercase string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Enabled => "ENABLED",
            Self::Disabled => "DISABLED",
            Self::Destroyed => "DESTROYED",
            Self::Unknown => "UNKNOWN",
        }
    }
}

impl fmt::Display for SecretVersionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Metadata for one GCP Secret Manager secret (never contains payload data).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRecord {
    pub name: String,
    pub project: String,
    pub secret_id: String,
    pub create_time: Option<String>,
    pub labels: BTreeMap<String, String>,
    pub replication_summary: String,
    pub cmek_keys: Vec<String>,
    pub expire_time: Option<String>,
    pub ttl: Option<String>,
    pub rotation_period: Option<String>,
    pub next_rotation_time: Option<String>,
    pub etag: Option<String>,
    pub version_aliases: BTreeMap<String, String>,
}

impl SecretRecord {
    /// Parse a GCP Secret Manager v1 `Secret` JSON object.
    pub fn from_json(value: &Value, fallback_project: &str) -> Result<Self, GcpApiError> {
        let name = value
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if name.is_empty() {
            return Err(GcpApiError::transport(
                "Secret Manager response missing required secret name",
            ));
        }

        let (parsed_project, parsed_secret_id) = parse_secret_name(&name);
        let project = if !fallback_project.is_empty() {
            fallback_project.to_string()
        } else {
            parsed_project.unwrap_or_default()
        };
        let secret_id = parsed_secret_id.unwrap_or_else(|| name.clone());

        let create_time = non_empty_str(value.get("createTime"));
        let expire_time = non_empty_str(value.get("expireTime"));
        let ttl = non_empty_str(value.get("ttl"));
        let etag = non_empty_str(value.get("etag"));

        let rotation = value.get("rotation");
        let rotation_period = rotation.and_then(|r| non_empty_str(r.get("rotationPeriod")));
        let next_rotation_time = rotation.and_then(|r| non_empty_str(r.get("nextRotationTime")));

        let mut labels = BTreeMap::new();
        if let Some(map) = value.get("labels").and_then(Value::as_object) {
            for (k, v) in map {
                if let Some(s) = v.as_str() {
                    labels.insert(k.clone(), s.to_string());
                }
            }
        }

        let mut version_aliases = BTreeMap::new();
        if let Some(map) = value.get("versionAliases").and_then(Value::as_object) {
            for (k, v) in map {
                if let Some(s) = v.as_str() {
                    version_aliases.insert(k.clone(), s.to_string());
                } else if let Some(n) = v.as_i64() {
                    version_aliases.insert(k.clone(), n.to_string());
                } else if let Some(n) = v.as_u64() {
                    version_aliases.insert(k.clone(), n.to_string());
                }
            }
        }

        let (replication_summary, cmek_keys) = parse_replication(value.get("replication"));

        Ok(Self {
            name,
            project,
            secret_id,
            create_time,
            labels,
            replication_summary,
            cmek_keys,
            expire_time,
            ttl,
            rotation_period,
            next_rotation_time,
            etag,
            version_aliases,
        })
    }
}

/// Metadata for one GCP Secret Manager secret version (never contains payload data).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretVersionRecord {
    pub name: String,
    pub version_id: String,
    pub state: SecretVersionState,
    pub create_time: Option<String>,
    pub destroy_time: Option<String>,
    pub scheduled_destroy_time: Option<String>,
    pub etag: Option<String>,
    pub replication_status: Option<String>,
}

impl SecretVersionRecord {
    /// Parse a GCP Secret Manager v1 `SecretVersion` JSON object.
    pub fn from_json(value: &Value) -> Result<Self, GcpApiError> {
        let name = value
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if name.is_empty() {
            return Err(GcpApiError::transport(
                "Secret Manager response missing required version name",
            ));
        }

        let version_id = parse_version_id(&name).unwrap_or_else(|| name.clone());
        let state = value
            .get("state")
            .and_then(Value::as_str)
            .map(SecretVersionState::parse)
            .unwrap_or(SecretVersionState::Unknown);

        let create_time = non_empty_str(value.get("createTime"));
        let destroy_time = non_empty_str(value.get("destroyTime"));
        let scheduled_destroy_time = non_empty_str(value.get("scheduledDestroyTime"));
        let etag = non_empty_str(value.get("etag"));
        let replication_status = parse_replication_status(value.get("replicationStatus"));

        Ok(Self {
            name,
            version_id,
            state,
            create_time,
            destroy_time,
            scheduled_destroy_time,
            etag,
            replication_status,
        })
    }
}

/// Raw secret payload bytes with mandatory redaction on `Debug`.
///
/// Intentionally does not implement `Serialize` or `Display` to prevent
/// accidental exposure of secret material in JSON outputs, logs, or traces.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretPayload {
    bytes: Vec<u8>,
}

impl SecretPayload {
    /// Wrap raw payload bytes.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            bytes: bytes.into(),
        }
    }

    /// Borrow the underlying payload bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consume the wrapper and take ownership of the underlying payload bytes.
    pub fn into_bytes(mut self) -> Vec<u8> {
        std::mem::take(&mut self.bytes)
    }

    /// Payload length in bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` if the payload contains zero bytes.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Decode the payload as lossy UTF-8.
    pub fn utf8_lossy(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.bytes)
    }

    /// Lowercase hexadecimal SHA-256 digest of the payload bytes.
    pub fn sha256_hex(&self) -> String {
        let digest = Sha256::digest(&self.bytes);
        let mut out = String::with_capacity(digest.len() * 2);
        for b in digest {
            use fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }
}

impl From<Vec<u8>> for SecretPayload {
    fn from(bytes: Vec<u8>) -> Self {
        Self::new(bytes)
    }
}

impl From<&[u8]> for SecretPayload {
    fn from(bytes: &[u8]) -> Self {
        Self::new(bytes.to_vec())
    }
}

impl Drop for SecretPayload {
    fn drop(&mut self) {
        self.bytes.fill(0);
    }
}

impl fmt::Debug for SecretPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

// ---------------------------------------------------------------------------
// REST transport functions (Secret Manager v1)
// ---------------------------------------------------------------------------

/// List all secrets in `project` (metadata-only, paginated across `nextPageToken`).
pub async fn list_secrets(
    client: &GcpClient,
    base: &str,
    project: &str,
) -> Result<Vec<SecretRecord>, GcpApiError> {
    let url = format!("{}/v1/projects/{project}/secrets", trim_base(base));
    let raw = client
        .list_all(&url, "secrets", Vec::new(), DEFAULT_PAGE_SIZE, true)
        .await?;
    raw.iter()
        .map(|v| SecretRecord::from_json(v, project))
        .collect()
}

/// Fetch metadata for one secret (never accesses secret payload).
pub async fn get_secret(
    client: &GcpClient,
    base: &str,
    project: &str,
    secret_id: &str,
) -> Result<SecretRecord, GcpApiError> {
    let url = format!(
        "{}/v1/projects/{project}/secrets/{secret_id}",
        trim_base(base)
    );
    let value = client
        .request(
            Method::GET,
            &url,
            RequestOpts::default()
                .with_quota()
                .with_timeout(DEFAULT_READ_TIMEOUT),
        )
        .await?;
    SecretRecord::from_json(&value, project)
}

/// Create a new secret container in `project` with `secret_id` and replication/policy `body`.
pub async fn create_secret(
    client: &GcpClient,
    base: &str,
    project: &str,
    secret_id: &str,
    body: &Value,
) -> Result<SecretRecord, GcpApiError> {
    let url = format!("{}/v1/projects/{project}/secrets", trim_base(base));
    let value = client
        .request(
            Method::POST,
            &url,
            RequestOpts::default()
                .with_param("secretId", secret_id)
                .with_body(body.clone())
                .with_quota()
                .with_timeout(DEFAULT_WRITE_TIMEOUT),
        )
        .await?;
    SecretRecord::from_json(&value, project)
}

/// Patch metadata/policy fields of an existing secret using `update_mask`.
pub async fn patch_secret(
    client: &GcpClient,
    base: &str,
    project: &str,
    secret_id: &str,
    update_mask: &str,
    body: &Value,
) -> Result<SecretRecord, GcpApiError> {
    let url = format!(
        "{}/v1/projects/{project}/secrets/{secret_id}",
        trim_base(base)
    );
    let value = client
        .request(
            Method::PATCH,
            &url,
            RequestOpts::default()
                .with_param("updateMask", update_mask)
                .with_body(body.clone())
                .with_quota()
                .with_timeout(DEFAULT_WRITE_TIMEOUT),
        )
        .await?;
    SecretRecord::from_json(&value, project)
}

/// List all versions of `secret_id` (metadata-only, paginated across `nextPageToken`).
pub async fn list_versions(
    client: &GcpClient,
    base: &str,
    project: &str,
    secret_id: &str,
) -> Result<Vec<SecretVersionRecord>, GcpApiError> {
    let url = format!(
        "{}/v1/projects/{project}/secrets/{secret_id}/versions",
        trim_base(base)
    );
    let raw = client
        .list_all(&url, "versions", Vec::new(), DEFAULT_PAGE_SIZE, true)
        .await?;
    raw.iter().map(SecretVersionRecord::from_json).collect()
}

/// Fetch metadata for one secret version (never accesses secret payload).
pub async fn get_version(
    client: &GcpClient,
    base: &str,
    project: &str,
    secret_id: &str,
    version_id: &str,
) -> Result<SecretVersionRecord, GcpApiError> {
    let url = format!(
        "{}/v1/projects/{project}/secrets/{secret_id}/versions/{version_id}",
        trim_base(base)
    );
    let value = client
        .request(
            Method::GET,
            &url,
            RequestOpts::default()
                .with_quota()
                .with_timeout(DEFAULT_READ_TIMEOUT),
        )
        .await?;
    SecretVersionRecord::from_json(&value)
}

/// Add a new version with raw `payload` bytes (base64-encoded in transit; never logged).
pub async fn add_secret_version(
    client: &GcpClient,
    base: &str,
    project: &str,
    secret_id: &str,
    payload: &[u8],
) -> Result<SecretVersionRecord, GcpApiError> {
    let url = format!(
        "{}/v1/projects/{project}/secrets/{secret_id}:addVersion",
        trim_base(base)
    );
    let encoded = base64_encode(payload);
    let body = json!({
        "payload": {
            "data": encoded
        }
    });
    let value = client
        .request(
            Method::POST,
            &url,
            RequestOpts::default()
                .with_body(body)
                .with_quota()
                .with_timeout(DEFAULT_WRITE_TIMEOUT),
        )
        .await?;
    SecretVersionRecord::from_json(&value)
}

/// Disable an enabled secret version.
pub async fn disable_version(
    client: &GcpClient,
    base: &str,
    project: &str,
    secret_id: &str,
    version_id: &str,
    etag: Option<&str>,
) -> Result<SecretVersionRecord, GcpApiError> {
    version_state_action(
        client, base, project, secret_id, version_id, "disable", etag,
    )
    .await
}

/// Re-enable a disabled secret version.
pub async fn enable_version(
    client: &GcpClient,
    base: &str,
    project: &str,
    secret_id: &str,
    version_id: &str,
    etag: Option<&str>,
) -> Result<SecretVersionRecord, GcpApiError> {
    version_state_action(client, base, project, secret_id, version_id, "enable", etag).await
}

/// Permanently destroy a secret version.
pub async fn destroy_version(
    client: &GcpClient,
    base: &str,
    project: &str,
    secret_id: &str,
    version_id: &str,
    etag: Option<&str>,
) -> Result<SecretVersionRecord, GcpApiError> {
    version_state_action(
        client, base, project, secret_id, version_id, "destroy", etag,
    )
    .await
}

/// Explicitly access and decode the raw payload bytes of a secret version.
///
/// SECURITY: Must only be invoked on explicit user request; never called by
/// discovery, listing, or hygiene auditing flows.
pub async fn access_secret_version(
    client: &GcpClient,
    base: &str,
    project: &str,
    secret_id: &str,
    version_id: &str,
) -> Result<SecretPayload, GcpApiError> {
    let url = format!(
        "{}/v1/projects/{project}/secrets/{secret_id}/versions/{version_id}:access",
        trim_base(base)
    );
    let value = client
        .request(
            Method::GET,
            &url,
            RequestOpts::default()
                .with_quota()
                .with_timeout(DEFAULT_READ_TIMEOUT),
        )
        .await?;
    let payload_obj = value
        .get("payload")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            GcpApiError::transport("Secret Manager :access response missing payload object")
        })?;
    let bytes = match payload_obj.get("data") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(encoded)) => base64_decode(encoded).map_err(|reason| {
            // Never include the encoded secret payload in error messages.
            GcpApiError::transport(format!(
                "Secret Manager :access returned invalid base64 payload ({reason})"
            ))
        })?,
        Some(_) => {
            return Err(GcpApiError::transport(
                "Secret Manager :access payload.data is not a string",
            ));
        }
    };
    Ok(SecretPayload::new(bytes))
}

async fn version_state_action(
    client: &GcpClient,
    base: &str,
    project: &str,
    secret_id: &str,
    version_id: &str,
    action: &str,
    etag: Option<&str>,
) -> Result<SecretVersionRecord, GcpApiError> {
    let url = format!(
        "{}/v1/projects/{project}/secrets/{secret_id}/versions/{version_id}:{action}",
        trim_base(base)
    );
    let body = match etag.map(str::trim).filter(|s| !s.is_empty()) {
        Some(tag) => json!({ "etag": tag }),
        None => json!({}),
    };
    let value = client
        .request(
            Method::POST,
            &url,
            RequestOpts::default()
                .with_body(body)
                .with_quota()
                .with_timeout(DEFAULT_WRITE_TIMEOUT),
        )
        .await?;
    SecretVersionRecord::from_json(&value)
}

// ---------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------

fn trim_base(base: &str) -> &str {
    base.trim_end_matches('/')
}

fn non_empty_str(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn parse_secret_name(name: &str) -> (Option<String>, Option<String>) {
    let parts: Vec<&str> = name.split('/').collect();
    if parts.len() >= 4 && parts[0] == "projects" && parts[2] == "secrets" {
        (Some(parts[1].to_string()), Some(parts[3].to_string()))
    } else {
        (None, None)
    }
}

fn parse_version_id(name: &str) -> Option<String> {
    let parts: Vec<&str> = name.split('/').collect();
    for pair in parts.windows(2) {
        if pair[0] == "versions" && !pair[1].is_empty() {
            return Some(pair[1].to_string());
        }
    }
    None
}

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !item.is_empty() && !vec.iter().any(|existing| existing == &item) {
        vec.push(item);
    }
}

fn parse_replication(replication: Option<&Value>) -> (String, Vec<String>) {
    let Some(rep) = replication.and_then(Value::as_object) else {
        return ("unknown".to_string(), Vec::new());
    };
    let mut cmek_keys = Vec::new();
    if let Some(auto) = rep.get("automatic") {
        if let Some(kms) = auto
            .pointer("/customerManagedEncryption/kmsKeyName")
            .and_then(Value::as_str)
        {
            push_unique(&mut cmek_keys, kms.to_string());
        }
        let summary = if cmek_keys.is_empty() {
            "automatic".to_string()
        } else {
            "automatic (CMEK)".to_string()
        };
        return (summary, cmek_keys);
    }
    if let Some(user_managed) = rep.get("userManaged") {
        let mut locations = Vec::new();
        if let Some(replicas) = user_managed.get("replicas").and_then(Value::as_array) {
            for replica in replicas {
                if let Some(loc) = replica.get("location").and_then(Value::as_str) {
                    push_unique(&mut locations, loc.to_string());
                }
                if let Some(kms) = replica
                    .pointer("/customerManagedEncryption/kmsKeyName")
                    .and_then(Value::as_str)
                {
                    push_unique(&mut cmek_keys, kms.to_string());
                }
            }
        }
        let mut summary = if locations.is_empty() {
            "user-managed".to_string()
        } else {
            format!("user-managed ({})", locations.join(", "))
        };
        if !cmek_keys.is_empty() {
            summary.push_str(" (CMEK)");
        }
        return (summary, cmek_keys);
    }
    ("unknown".to_string(), cmek_keys)
}

fn parse_replication_status(status: Option<&Value>) -> Option<String> {
    let obj = status.and_then(Value::as_object)?;
    if let Some(auto) = obj.get("automatic") {
        let has_cmek = auto
            .pointer("/customerManagedEncryption/kmsKeyVersionName")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty());
        return Some(if has_cmek {
            "automatic (CMEK)".to_string()
        } else {
            "automatic".to_string()
        });
    }
    if let Some(user_managed) = obj.get("userManaged") {
        let mut locations = Vec::new();
        let mut has_cmek = false;
        if let Some(replicas) = user_managed.get("replicas").and_then(Value::as_array) {
            for replica in replicas {
                if let Some(loc) = replica.get("location").and_then(Value::as_str) {
                    push_unique(&mut locations, loc.to_string());
                }
                if replica
                    .pointer("/customerManagedEncryption/kmsKeyVersionName")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
                {
                    has_cmek = true;
                }
            }
        }
        let mut out = if locations.is_empty() {
            "user-managed".to_string()
        } else {
            format!("user-managed ({})", locations.join(", "))
        };
        if has_cmek {
            out.push_str(" (CMEK)");
        }
        return Some(out);
    }
    None
}

// ---------------------------------------------------------------------------
// Minimal RFC 4648 standard Base64 encoder/decoder (zero external deps)
// ---------------------------------------------------------------------------

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encode bytes using RFC 4648 standard base64 with `=` padding.
pub fn base64_encode(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Decode RFC 4648 standard (or URL-safe) base64 with optional ASCII whitespace.
pub fn base64_decode(input: &str) -> Result<Vec<u8>, &'static str> {
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    if cleaned.len() % 4 == 1 {
        return Err("invalid base64 length");
    }

    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3 + 2);
    let mut i = 0;
    while i < cleaned.len() {
        let rem = cleaned.len() - i;
        let c0 = decode_b64_char(cleaned[i])?;
        let c1 = decode_b64_char(cleaned[i + 1])?;

        if rem == 2 {
            if (c1 & 0x0f) != 0 {
                return Err("non-zero trailing bits");
            }
            out.push((c0 << 2) | (c1 >> 4));
            break;
        }
        if rem == 3 {
            if cleaned[i + 2] == b'=' {
                return Err("invalid padding");
            }
            let c2 = decode_b64_char(cleaned[i + 2])?;
            if (c2 & 0x03) != 0 {
                return Err("non-zero trailing bits");
            }
            out.push((c0 << 2) | (c1 >> 4));
            out.push((c1 << 4) | (c2 >> 2));
            break;
        }

        let b2 = cleaned[i + 2];
        let b3 = cleaned[i + 3];
        if b2 == b'=' {
            if b3 != b'=' || i + 4 != cleaned.len() {
                return Err("misplaced padding");
            }
            if (c1 & 0x0f) != 0 {
                return Err("non-zero trailing bits");
            }
            out.push((c0 << 2) | (c1 >> 4));
            break;
        }
        let c2 = decode_b64_char(b2)?;
        if b3 == b'=' {
            if i + 4 != cleaned.len() {
                return Err("misplaced padding");
            }
            if (c2 & 0x03) != 0 {
                return Err("non-zero trailing bits");
            }
            out.push((c0 << 2) | (c1 >> 4));
            out.push((c1 << 4) | (c2 >> 2));
            break;
        }
        let c3 = decode_b64_char(b3)?;
        out.push((c0 << 2) | (c1 >> 4));
        out.push((c1 << 4) | (c2 >> 2));
        out.push((c2 << 6) | c3);
        i += 4;
    }

    Ok(out)
}

fn decode_b64_char(b: u8) -> Result<u8, &'static str> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' | b'-' => Ok(62),
        b'/' | b'_' => Ok(63),
        _ => Err("invalid base64 character"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_api_base_honors_override_and_trims_trailing_slash() {
        assert_eq!(
            resolve_api_base(None),
            "https://secretmanager.googleapis.com"
        );
        assert_eq!(
            resolve_api_base(Some("   ")),
            "https://secretmanager.googleapis.com"
        );
        assert_eq!(
            resolve_api_base(Some("http://127.0.0.1:8080/")),
            "http://127.0.0.1:8080"
        );
    }

    #[test]
    fn base64_rfc4648_test_vectors_and_roundtrip() {
        let vectors: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ];
        for &(raw, encoded) in vectors {
            assert_eq!(base64_encode(raw), encoded);
            assert_eq!(base64_decode(encoded).unwrap(), raw);
        }

        // Binary payload covering all 256 byte values.
        let all_bytes: Vec<u8> = (0u8..=255u8).collect();
        let encoded = base64_encode(&all_bytes);
        assert_eq!(base64_decode(&encoded).unwrap(), all_bytes);

        // Invalid base64 inputs are rejected.
        assert!(base64_decode("A").is_err());
        assert!(base64_decode("!!!!").is_err());
        assert!(base64_decode("Zg==AAAA").is_err());
        assert!(base64_decode("Zh==").is_err()); // non-zero trailing bits
    }

    #[test]
    fn secret_payload_debug_redacts_and_computes_sha256() {
        let raw = b"demo-super-secret-value-123";
        let payload = SecretPayload::new(raw.to_vec());

        assert_eq!(format!("{payload:?}"), "[REDACTED]");
        assert!(!format!("{payload:?}").contains("demo-super-secret"));
        assert_eq!(payload.as_bytes(), raw);
        assert_eq!(payload.len(), raw.len());
        assert!(!payload.is_empty());
        assert_eq!(payload.utf8_lossy(), "demo-super-secret-value-123");

        // Known SHA-256 of "abc" = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
        let abc = SecretPayload::new(b"abc".to_vec());
        assert_eq!(
            abc.sha256_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(SecretPayload::new(Vec::new()).is_empty());
        assert_eq!(payload.into_bytes(), raw);
    }

    #[test]
    fn parse_secret_record_automatic_and_user_managed_cmek() {
        let auto_cmek = json!({
            "name": "projects/123456789/secrets/db-pass",
            "createTime": "2026-01-01T00:00:00Z",
            "labels": { "env": "prod", "team": "platform" },
            "replication": {
                "automatic": {
                    "customerManagedEncryption": {
                        "kmsKeyName": "projects/demo-kms/locations/global/keyRings/kr/cryptoKeys/k1"
                    }
                }
            },
            "expireTime": "2027-01-01T00:00:00Z",
            "rotation": {
                "rotationPeriod": "2592000s",
                "nextRotationTime": "2026-02-01T00:00:00Z"
            },
            "etag": "\"abc\"",
            "versionAliases": { "prod": "3", "canary": 4 }
        });
        let rec = SecretRecord::from_json(&auto_cmek, "demo-proj").unwrap();
        assert_eq!(rec.project, "demo-proj");
        assert_eq!(rec.secret_id, "db-pass");
        assert_eq!(rec.replication_summary, "automatic (CMEK)");
        assert_eq!(
            rec.cmek_keys,
            vec!["projects/demo-kms/locations/global/keyRings/kr/cryptoKeys/k1"]
        );
        assert_eq!(rec.rotation_period.as_deref(), Some("2592000s"));
        assert_eq!(
            rec.version_aliases.get("prod").map(String::as_str),
            Some("3")
        );
        assert_eq!(
            rec.version_aliases.get("canary").map(String::as_str),
            Some("4")
        );

        let user_managed = json!({
            "name": "projects/demo-proj/secrets/api-key",
            "replication": {
                "userManaged": {
                    "replicas": [
                        { "location": "us-central1" },
                        { "location": "europe-west1" }
                    ]
                }
            }
        });
        let rec2 = SecretRecord::from_json(&user_managed, "").unwrap();
        assert_eq!(rec2.project, "demo-proj");
        assert_eq!(rec2.secret_id, "api-key");
        assert_eq!(
            rec2.replication_summary,
            "user-managed (us-central1, europe-west1)"
        );
        assert!(rec2.cmek_keys.is_empty());
    }
}
