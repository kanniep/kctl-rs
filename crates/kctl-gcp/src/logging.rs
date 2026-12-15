//! Cloud Logging v2 entries:list reads (async, pooled, quota-aware).
//!
//! Reuses the shared GcpClient. Resource-scoped filters are built by
//! kctl-resources::observability; this module is transport + normalization.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::client::{GcpClient, RequestOpts};
use crate::error::GcpApiError;

/// Logging API base (KCTL_LOGGING_ENDPOINT override for tests).
pub fn logging_api_base() -> String {
    std::env::var("KCTL_LOGGING_ENDPOINT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://logging.googleapis.com/v2".into())
}

/// One normalized log entry (newest-first as returned by the API).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp: String,
    pub severity: String,
    pub message: String,
    pub log_name: String,
    pub resource_type: String,
    pub resource_labels: BTreeMap<String, String>,
}

fn labels_map(v: &Value) -> BTreeMap<String, String> {
    v.as_object()
        .map(|m| {
            m.iter()
                .filter_map(|(k, val)| val.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

fn entry_message(v: &Value) -> String {
    if let Some(t) = v.get("textPayload").and_then(Value::as_str) {
        return t.to_string();
    }
    if let Some(j) = v.get("jsonPayload") {
        if !j.is_null() {
            return j.to_string();
        }
    }
    if let Some(p) = v.get("protoPayload") {
        if !p.is_null() {
            return p.to_string();
        }
    }
    String::new()
}

fn parse_entry(v: &Value) -> LogEntry {
    LogEntry {
        timestamp: v
            .get("timestamp")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        severity: v
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("DEFAULT")
            .to_string(),
        message: entry_message(v),
        log_name: v
            .get("logName")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        resource_type: v
            .get("resource")
            .and_then(|r| r.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        resource_labels: labels_map(
            v.get("resource")
                .and_then(|r| r.get("labels"))
                .unwrap_or(&Value::Null),
        ),
    }
}

/// List the most recent entries matching a resource-scoped filter.
pub async fn list_entries(
    client: &GcpClient,
    base: &str,
    project: &str,
    filter: &str,
    order_by: &str,
    page_size: usize,
) -> Result<Vec<LogEntry>, GcpApiError> {
    let url = format!("{}/entries:list", base.trim_end_matches('/'));
    let body = json!({
        "resourceNames": [format!("projects/{project}")],
        "filter": filter,
        "orderBy": order_by,
        "pageSize": page_size,
    });
    let resp = client
        .request(
            reqwest::Method::POST,
            &url,
            RequestOpts::default().with_body(body).with_quota(),
        )
        .await?;
    Ok(resp
        .get("entries")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(parse_entry).collect())
        .unwrap_or_default())
}
