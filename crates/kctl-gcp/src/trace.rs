//! Cloud Trace v1 read API (list with latency/span filters + get span waterfall).
//!
//! v2 is write-only (batchWrite); investigation reads use v1. Tracing is optional:
//! empty results mean "tracing not enabled / no matching traces", not an error.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client::GcpClient;
use crate::error::GcpApiError;

/// Cloud Trace v1 API base (KCTL_TRACE_ENDPOINT override for tests).
pub fn trace_api_base() -> String {
    std::env::var("KCTL_TRACE_ENDPOINT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://cloudtrace.googleapis.com/v1".into())
}

/// A trace summary (root span latency) for the search list.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceSummary {
    pub trace_id: String,
    pub root_name: String,
    pub latency_ms: f64,
    pub start: String,
    pub span_count: usize,
}

/// One span in a trace waterfall.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceSpan {
    pub span_id: String,
    pub parent_span_id: String,
    pub name: String,
    pub start: f64,
    pub end: f64,
    pub kind: String,
    pub status_code: Option<String>,
    pub labels: BTreeMap<String, String>,
}

/// A full trace (span waterfall).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceDetail {
    pub trace_id: String,
    pub spans: Vec<TraceSpan>,
}

fn epoch(s: &str) -> f64 {
    s.parse::<jiff::Timestamp>()
        .map(|t| t.as_second() as f64)
        .unwrap_or(0.0)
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

fn parse_span(v: &Value) -> TraceSpan {
    let labels = labels_map(v.get("labels").unwrap_or(&Value::Null));
    let status_code = labels
        .get("/http/status_code")
        .or_else(|| labels.get("status.code"))
        .or_else(|| labels.get("http.status_code"))
        .cloned();
    TraceSpan {
        span_id: v
            .get("spanId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        parent_span_id: v
            .get("parentSpanId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        name: v
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        start: epoch(v.get("startTime").and_then(Value::as_str).unwrap_or("")),
        end: epoch(v.get("endTime").and_then(Value::as_str).unwrap_or("")),
        kind: v
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("UNSPECIFIED")
            .to_string(),
        status_code,
        labels,
    }
}

fn parse_summary(v: &Value) -> TraceSummary {
    let spans = v
        .get("spans")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let root = spans
        .iter()
        .find(|s| {
            s.get("parentSpanId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
        })
        .or_else(|| spans.first())
        .cloned()
        .unwrap_or(Value::Null);
    let start = root.get("startTime").and_then(Value::as_str).unwrap_or("");
    let end = root.get("endTime").and_then(Value::as_str).unwrap_or("");
    TraceSummary {
        trace_id: v
            .get("traceId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        root_name: root
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        latency_ms: (epoch(end) - epoch(start)) * 1000.0,
        start: start.to_string(),
        span_count: spans.len(),
    }
}

/// Search traces (filter e.g. "latency:1s", "root:/api", "span:GET"). view=ROOTSPAN.
pub async fn list_traces(
    client: &GcpClient,
    base: &str,
    project: &str,
    filter: &str,
    start: &str,
    end: &str,
    page_size: usize,
) -> Result<Vec<TraceSummary>, GcpApiError> {
    let url = format!("{}/projects/{}/traces", base.trim_end_matches('/'), project);
    let mut params = vec![
        ("startTime".to_string(), start.to_string()),
        ("endTime".to_string(), end.to_string()),
        ("pageSize".to_string(), page_size.to_string()),
        ("view".to_string(), "ROOTSPAN".to_string()),
    ];
    if !filter.trim().is_empty() {
        params.push(("filter".to_string(), filter.to_string()));
    }
    let raws = client
        .list_all(&url, "traces", params, page_size as u32, true)
        .await?;
    let mut out: Vec<TraceSummary> = raws.iter().map(parse_summary).collect();
    out.sort_by(|a, b| {
        b.latency_ms
            .partial_cmp(&a.latency_ms)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    Ok(out)
}

/// Get a full trace (span waterfall) by ID.
pub async fn get_trace(
    client: &GcpClient,
    base: &str,
    project: &str,
    trace_id: &str,
) -> Result<TraceDetail, GcpApiError> {
    let url = format!(
        "{}/projects/{}/traces/{}",
        base.trim_end_matches('/'),
        project,
        trace_id
    );
    let v = client
        .request(
            reqwest::Method::GET,
            &url,
            crate::client::RequestOpts::default().with_quota(),
        )
        .await?;
    let mut spans: Vec<TraceSpan> = v
        .get("spans")
        .and_then(Value::as_array)
        .map(|a| a.iter().map(parse_span).collect())
        .unwrap_or_default();
    spans.sort_by(|a, b| {
        a.start
            .partial_cmp(&b.start)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    Ok(TraceDetail {
        trace_id: trace_id.to_string(),
        spans,
    })
}
