//! Cloud Storage JSON API: bucket listing, folder-aware object browsing, and
//! media download. Read-only exploration; mutations are out of scope.

use serde_json::Value;

use crate::client::{GcpClient, RequestOpts};
use crate::error::GcpApiError;

/// Cloud Storage API base (override with `KCTL_STORAGE_ENDPOINT` for tests).
pub fn storage_api_base() -> String {
    std::env::var("KCTL_STORAGE_ENDPOINT")
        .unwrap_or_else(|_| "https://storage.googleapis.com".into())
}

/// A storage bucket.
#[derive(Debug, Clone, PartialEq)]
pub struct Bucket {
    pub name: String,
    pub location: String,
    pub storage_class: String,
    pub time_created: String,
}

fn parse_bucket(v: &Value) -> Bucket {
    Bucket {
        name: v["name"].as_str().unwrap_or("").to_string(),
        location: v["location"].as_str().unwrap_or("").to_string(),
        storage_class: v["storageClass"].as_str().unwrap_or("").to_string(),
        time_created: v["timeCreated"].as_str().unwrap_or("").to_string(),
    }
}

/// List buckets in a project.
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

/// An object (file) in a bucket.
#[derive(Debug, Clone, PartialEq)]
pub struct GcsObject {
    pub name: String,
    pub size: u64,
    pub updated: String,
    pub content_type: String,
}

fn parse_object(v: &Value) -> GcsObject {
    GcsObject {
        name: v["name"].as_str().unwrap_or("").to_string(),
        size: v["size"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0),
        updated: v["updated"].as_str().unwrap_or("").to_string(),
        content_type: v["contentType"].as_str().unwrap_or("").to_string(),
    }
}

/// A folder-aware object listing: `prefixes` are sub-folders (delimiter `/`),
/// `objects` are the files at this level.
#[derive(Debug, Clone, Default, PartialEq)]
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
    let url = format!("{}/storage/v1/b/{}/o", base.trim_end_matches('/'), bucket);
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

/// Download an object's media bytes (`?alt=media`).
pub async fn download_object(
    client: &GcpClient,
    base: &str,
    bucket: &str,
    object: &str,
) -> Result<Vec<u8>, GcpApiError> {
    let url = format!(
        "{}/storage/v1/b/{}/o/{}",
        base.trim_end_matches('/'),
        bucket,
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
}
