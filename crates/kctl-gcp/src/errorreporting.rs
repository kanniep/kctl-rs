//! Cloud Error Reporting v1beta1 groupStats reads (async, quota-aware).
//!
//! Groups similar errors with counts + trend + affected services. When a service
//! does not report to Error Reporting, kctl-resources::investigate falls back to
//! client-side grouping of ERROR/CRITICAL Cloud Logging entries.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client::GcpClient;
use crate::error::GcpApiError;

/// Error Reporting API base (KCTL_ERRORREPORTING_ENDPOINT override for tests).
pub fn errorreporting_api_base() -> String {
    std::env::var("KCTL_ERRORREPORTING_ENDPOINT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://clouderrorreporting.googleapis.com/v1beta1".into())
}

/// One error-count bucket over a time interval.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimedCount {
    pub count: i64,
    pub start: String,
    pub end: String,
}

/// A normalized error group (ranked by count).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorGroup {
    pub group_id: String,
    pub name: String,
    pub count: i64,
    pub first_seen: String,
    pub last_seen: String,
    pub affected_services: Vec<String>,
    pub timed_counts: Vec<TimedCount>,
}

fn parse_group(v: &Value) -> ErrorGroup {
    let group = v.get("group").cloned().unwrap_or(Value::Null);
    let affected_services = v
        .get("affectedServices")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|s| s.get("service").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let timed_counts = v
        .get("timedCounts")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|t| TimedCount {
                    count: t.get("count").and_then(Value::as_i64).unwrap_or(0),
                    start: t
                        .get("startTime")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    end: t
                        .get("endTime")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                })
                .collect()
        })
        .unwrap_or_default();
    ErrorGroup {
        group_id: group
            .get("groupId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        name: group
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        count: v.get("count").and_then(Value::as_i64).unwrap_or(0),
        first_seen: v
            .get("firstSeenTime")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        last_seen: v
            .get("lastSeenTime")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        affected_services,
        timed_counts,
    }
}

/// List error groups for a project (optionally one service), ranked by count.
pub async fn list_group_stats(
    client: &GcpClient,
    base: &str,
    project: &str,
    service: Option<&str>,
    period: &str,
    page_size: usize,
) -> Result<Vec<ErrorGroup>, GcpApiError> {
    let url = format!(
        "{}/projects/{}/groupStats",
        base.trim_end_matches('/'),
        project
    );
    let mut params = vec![
        ("order".to_string(), "COUNT_DESC".to_string()),
        ("pageSize".to_string(), page_size.to_string()),
        ("timeRange.period".to_string(), period.to_string()),
    ];
    if let Some(svc) = service {
        params.push(("serviceFilter.service".to_string(), svc.to_string()));
    }
    let raws = client
        .list_all(&url, "errorGroupStats", params, page_size as u32, true)
        .await?;
    Ok(raws.iter().map(parse_group).collect())
}
