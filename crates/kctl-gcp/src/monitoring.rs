//! Cloud Monitoring v3 time-series reads (async, pooled, quota-aware).
//!
//! Reuses the shared GcpClient (HTTP/2 + retry + quota project). Curated metric
//! filters are built by kctl-resources::observability; this module is transport.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client::GcpClient;
use crate::error::GcpApiError;

/// Monitoring API base (KCTL_MONITORING_ENDPOINT override for tests).
pub fn monitoring_api_base() -> String {
    std::env::var("KCTL_MONITORING_ENDPOINT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://monitoring.googleapis.com/v3".into())
}

/// One normalized time-series point: epoch seconds + scalar value.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct MetricPoint {
    pub time: f64,
    pub value: f64,
}

/// One normalized time series (points chronological ascending).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeSeries {
    pub metric_type: String,
    pub metric_labels: BTreeMap<String, String>,
    pub resource_type: String,
    pub resource_labels: BTreeMap<String, String>,
    pub points: Vec<MetricPoint>,
}

/// A timeSeries.list query (interval is (start, end], RFC3339 timestamps).
#[derive(Debug, Clone)]
pub struct TimeSeriesQuery<'a> {
    pub project: &'a str,
    pub filter: &'a str,
    pub start: &'a str,
    pub end: &'a str,
    pub alignment_period: &'a str,
    pub aligner: &'a str,
    pub reducer: Option<&'a str>,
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

fn rfc3339_epoch(s: &str) -> Option<f64> {
    s.parse::<jiff::Timestamp>()
        .ok()
        .map(|t| t.as_second() as f64)
}

fn point_value(v: &Value) -> Option<f64> {
    if let Some(d) = v.get("doubleValue").and_then(Value::as_f64) {
        return Some(d);
    }
    if let Some(i) = v.get("int64Value") {
        if let Some(n) = i.as_i64() {
            return Some(n as f64);
        }
        if let Some(s) = i.as_str() {
            return s.parse().ok();
        }
    }
    // Distribution: use the mean (aligners like ALIGN_PERCENTILE_99 pre-reduce).
    v.get("distributionValue")
        .and_then(|d| d.get("mean"))
        .and_then(Value::as_f64)
}

fn parse_time_series(v: &Value) -> TimeSeries {
    let mut points: Vec<MetricPoint> = v
        .get("points")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|p| {
                    let time = p
                        .get("interval")
                        .and_then(|i| i.get("endTime"))
                        .and_then(Value::as_str)
                        .and_then(rfc3339_epoch)?;
                    let value = point_value(p.get("value")?)?;
                    Some(MetricPoint { time, value })
                })
                .collect()
        })
        .unwrap_or_default();
    // API returns newest-first; charts want chronological ascending.
    points.reverse();
    TimeSeries {
        metric_type: v
            .get("metric")
            .and_then(|m| m.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        metric_labels: labels_map(
            v.get("metric")
                .and_then(|m| m.get("labels"))
                .unwrap_or(&Value::Null),
        ),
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
        points,
    }
}

/// Fetch + normalize all matching time series (paginated, quota-bearing).
pub async fn query_time_series(
    client: &GcpClient,
    base: &str,
    q: &TimeSeriesQuery<'_>,
) -> Result<Vec<TimeSeries>, GcpApiError> {
    let url = format!(
        "{}/projects/{}/timeSeries",
        base.trim_end_matches('/'),
        q.project
    );
    let mut params = vec![
        ("filter".to_string(), q.filter.to_string()),
        ("interval.startTime".to_string(), q.start.to_string()),
        ("interval.endTime".to_string(), q.end.to_string()),
        (
            "aggregation.alignmentPeriod".to_string(),
            q.alignment_period.to_string(),
        ),
        (
            "aggregation.perSeriesAligner".to_string(),
            q.aligner.to_string(),
        ),
        ("view".to_string(), "FULL".to_string()),
    ];
    if let Some(r) = q.reducer {
        params.push(("aggregation.crossSeriesReducer".to_string(), r.to_string()));
    }
    let raws = client
        .list_all(&url, "timeSeries", params, 1000, true)
        .await?;
    Ok(raws.iter().map(parse_time_series).collect())
}

/// A normalized alerting incident (read-only Monitoring v3 Alert).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub name: String,
    pub state: String,
    pub policy_name: String,
    pub condition_name: String,
    pub start_time: String,
    pub end_time: String,
    pub resource_type: String,
    pub resource_labels: BTreeMap<String, String>,
    pub summary: String,
}

fn parse_alert(v: &Value) -> Alert {
    let resource = v.get("resource").cloned().unwrap_or(Value::Null);
    let condition = v.get("conditionName").and_then(Value::as_str).unwrap_or("");
    Alert {
        name: v
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        state: v
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("STATE_UNSPECIFIED")
            .to_string(),
        policy_name: v
            .get("policyName")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        condition_name: condition.to_string(),
        start_time: v
            .get("startTime")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        end_time: v
            .get("endTime")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        resource_type: resource
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        resource_labels: labels_map(resource.get("labels").unwrap_or(&Value::Null)),
        summary: v
            .get("summary")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(condition)
            .to_string(),
    }
}

/// List alerting incidents for a project (optionally filtered by state, e.g. OPEN).
pub async fn list_alerts(
    client: &GcpClient,
    base: &str,
    project: &str,
    state: Option<&str>,
    page_size: usize,
) -> Result<Vec<Alert>, GcpApiError> {
    let url = format!("{}/projects/{}/alerts", base.trim_end_matches('/'), project);
    let mut params = vec![("pageSize".to_string(), page_size.to_string())];
    if let Some(s) = state {
        params.push(("filter".to_string(), format!("state=\"{s}\"")));
    }
    let raws = client
        .list_all(&url, "alerts", params, page_size as u32, true)
        .await?;
    Ok(raws.iter().map(parse_alert).collect())
}
