//! Investigation engine: correlate the signals an SRE gathers when something is
//! wrong — open alerts, top error groups (with trend), and slow traces — for one
//! resource over a time window.
//!
//! Graceful degradation: logs are the universal substrate. Error groups come from
//! Error Reporting when available, else from client-side grouping of ERROR/CRITICAL
//! Cloud Logging entries. Tracing is optional (empty/disabled is reported, never
//! fatal). Works with zero tracing or Error Reporting setup.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use kctl_gcp::errorreporting::{ErrorGroup, errorreporting_api_base, list_group_stats};
use kctl_gcp::logging::{LogEntry, logging_api_base};
use kctl_gcp::monitoring::{Alert, list_alerts, monitoring_api_base};
use kctl_gcp::trace::{TraceSummary, list_traces, trace_api_base};
use kctl_gcp::{GcpApiError, GcpClient};

use crate::observability::{ObsTarget, Range, fetch_logs};

/// Where an error triage group came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupSource {
    ErrorReporting,
    Logs,
}

/// One ranked error triage group (count + trend + affected services).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageGroup {
    pub name: String,
    pub count: i64,
    pub services: Vec<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub source: GroupSource,
    pub trend: Vec<i64>,
}

/// API bases for the investigation sources (env-overridable, injectable).
#[derive(Debug, Clone)]
pub struct InvestigateBases {
    pub monitoring: String,
    pub errorreporting: String,
    pub trace: String,
    pub logging: String,
}

impl Default for InvestigateBases {
    fn default() -> Self {
        Self {
            monitoring: monitoring_api_base(),
            errorreporting: errorreporting_api_base(),
            trace: trace_api_base(),
            logging: logging_api_base(),
        }
    }
}

/// The correlated investigation result for one resource/window.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Investigation {
    pub target_display: String,
    pub project: String,
    pub window_label: String,
    pub alerts: Vec<Alert>,
    pub error_groups: Vec<TriageGroup>,
    pub traces: Vec<TraceSummary>,
    pub tracing_available: bool,
    pub error_reporting_available: bool,
}

/// Normalize an error message into a grouping signature: lowercase, collapse
/// digit runs to N and whitespace to single spaces, truncate.
pub fn error_signature(msg: &str) -> String {
    let mut out = String::new();
    let mut prev_digit = false;
    for c in msg.to_lowercase().chars() {
        if c.is_ascii_digit() {
            if !prev_digit {
                out.push('N');
            }
            prev_digit = true;
        } else {
            prev_digit = false;
            if c.is_whitespace() {
                if !out.ends_with(' ') {
                    out.push(' ');
                }
            } else {
                out.push(c);
            }
        }
    }
    out.trim().chars().take(120).collect()
}

fn service_of(entry: &LogEntry) -> Option<String> {
    for key in [
        "service_name",
        "instance_id",
        "database_id",
        "cluster_id",
        "job_name",
    ] {
        if let Some(v) = entry.resource_labels.get(key) {
            return Some(v.clone());
        }
    }
    None
}

/// Client-side grouping of ERROR/CRITICAL log entries (no-Error-Reporting fallback).
pub fn group_error_logs(entries: &[LogEntry]) -> Vec<TriageGroup> {
    struct Acc {
        name: String,
        count: i64,
        services: Vec<String>,
        first: String,
        last: String,
    }
    let mut groups: BTreeMap<String, Acc> = BTreeMap::new();
    for e in entries {
        let sev = e.severity.to_uppercase();
        if !matches!(sev.as_str(), "ERROR" | "CRITICAL" | "ALERT" | "EMERGENCY") {
            continue;
        }
        let sig = error_signature(&e.message);
        if sig.is_empty() {
            continue;
        }
        let acc = groups.entry(sig).or_insert_with(|| Acc {
            name: e.message.chars().take(120).collect(),
            count: 0,
            services: vec![],
            first: e.timestamp.clone(),
            last: e.timestamp.clone(),
        });
        acc.count += 1;
        if e.timestamp < acc.first {
            acc.first = e.timestamp.clone();
        }
        if e.timestamp > acc.last {
            acc.last = e.timestamp.clone();
        }
        if let Some(svc) = service_of(e) {
            if !acc.services.contains(&svc) {
                acc.services.push(svc);
            }
        }
    }
    let mut out: Vec<TriageGroup> = groups
        .into_values()
        .map(|a| TriageGroup {
            name: a.name,
            count: a.count,
            services: a.services,
            first_seen: a.first,
            last_seen: a.last,
            source: GroupSource::Logs,
            trend: vec![],
        })
        .collect();
    out.sort_by_key(|g| std::cmp::Reverse(g.count));
    out
}

fn triage_from_er(g: &ErrorGroup) -> TriageGroup {
    TriageGroup {
        name: g.name.clone(),
        count: g.count,
        services: g.affected_services.clone(),
        first_seen: g.first_seen.clone(),
        last_seen: g.last_seen.clone(),
        source: GroupSource::ErrorReporting,
        trend: g.timed_counts.iter().map(|t| t.count).collect(),
    }
}

fn range_period(range: Range) -> String {
    format!("{}s", range.seconds())
}

/// Gather correlated investigation signals for a target over a range.
pub async fn investigate(
    client: &GcpClient,
    bases: &InvestigateBases,
    target: &ObsTarget,
    range: Range,
    now: jiff::Timestamp,
    service_name: Option<&str>,
    min_latency_ms: Option<u64>,
) -> Result<Investigation, GcpApiError> {
    let start = jiff::Timestamp::from_second(now.as_second() - range.seconds())
        .map_err(|e| GcpApiError::transport(format!("range: {e}")))?;
    let start_s = start.to_string();
    let end_s = now.to_string();

    let period = range_period(range);
    let filter = min_latency_ms
        .map(|ms| format!("latency:{}ms", ms))
        .unwrap_or_default();

    // Alerts, Error Reporting, and traces are independent — fetch concurrently
    // on the single event loop (no threads). The log fallback depends on the ER
    // result, so it runs after the join only when ER yielded no groups.
    let (alerts_res, er_res, traces_res) = tokio::join!(
        list_alerts(client, &bases.monitoring, &target.project, Some("OPEN"), 50),
        list_group_stats(
            client,
            &bases.errorreporting,
            &target.project,
            service_name,
            &period,
            20
        ),
        list_traces(
            client,
            &bases.trace,
            &target.project,
            &filter,
            &start_s,
            &end_s,
            20
        ),
    );

    let alerts = alerts_res.unwrap_or_default();
    let mut error_groups: Vec<TriageGroup> = Vec::new();
    let mut error_reporting_available = false;
    if let Ok(groups) = er_res {
        if !groups.is_empty() {
            error_reporting_available = true;
            error_groups = groups.iter().map(triage_from_er).collect();
        }
    }
    if error_groups.is_empty() {
        let logs = fetch_logs(client, &bases.logging, target, Some("ERROR"), None, 200)
            .await
            .unwrap_or_default();
        error_groups = group_error_logs(&logs);
    }

    let (tracing_available, traces) = match traces_res {
        Ok(t) => (true, t),
        Err(_) => (false, vec![]),
    };

    Ok(Investigation {
        target_display: target.display.clone(),
        project: target.project.clone(),
        window_label: range.label().to_string(),
        alerts,
        error_groups,
        traces,
        tracing_available,
        error_reporting_available,
    })
}
