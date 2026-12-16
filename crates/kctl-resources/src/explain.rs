//! Per-resource explainer: "why is it broken / what should I know".
//!
//! Pure (no I/O, no terminal): resource facts + recent logs + firing alerts
//! produce a ranked list of findings. Extraction helpers turn each adapter
//! resource into [`Facts`]; [`explain`] applies deterministic rules.

use crate::cai::CaiAsset;
use crate::cloudrun::{RunKind, RunResource};
use crate::maintenance::{MaResource, ServiceKind};
use kctl_gcp::logging::LogEntry;
use kctl_gcp::monitoring::Alert;
use serde::Serialize;

/// Finding severity, ordered most-severe first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Severity {
    Critical,
    Warning,
    Info,
}

/// One actionable observation about a resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub severity: Severity,
    pub code: &'static str,
    pub title: String,
    pub detail: String,
    pub recommendation: String,
}

/// Normalized, adapter-agnostic resource facts consumed by [`explain`].
#[derive(Debug, Clone, Default)]
pub struct Facts {
    pub kind: String,
    pub name: String,
    pub project: String,
    pub location: String,
    pub status: String,
    pub healthy: bool,
    pub is_job: bool,
    pub min_instances: Option<i64>,
    pub ingress: Option<String>,
    pub reconciling: bool,
    pub terminal_condition: Option<String>,
    pub service: Option<ServiceKind>,
    pub current_version: Option<String>,
    pub latest_version: Option<String>,
    pub scheduled_start: Option<String>,
    pub window_set: bool,
    pub has_env_label: bool,
}

fn is_error_severity(sev: &str) -> bool {
    matches!(
        sev.to_ascii_uppercase().as_str(),
        "ERROR" | "CRITICAL" | "ALERT" | "EMERGENCY"
    )
}

fn alert_firing(state: &str) -> bool {
    !matches!(
        state.to_ascii_uppercase().as_str(),
        "CLOSED" | "RESOLVED" | "OK"
    )
}

/// Extract facts from a Cloud Run service/job.
pub fn facts_from_run(r: &RunResource) -> Facts {
    Facts {
        kind: match r.kind {
            RunKind::Service => "Cloud Run service".into(),
            RunKind::Job => "Cloud Run job".into(),
        },
        name: r.name.clone(),
        project: r.project.clone(),
        location: r.location.clone(),
        status: r.terminal_condition.clone().unwrap_or_else(|| {
            if r.reconciling {
                "RECONCILING".into()
            } else {
                "READY".into()
            }
        }),
        healthy: r.latest_ready_revision.is_some()
            && !r.reconciling
            && r.terminal_condition.is_none(),
        is_job: r.kind == RunKind::Job,
        min_instances: r.min_instances,
        ingress: r.ingress.clone(),
        reconciling: r.reconciling,
        terminal_condition: r.terminal_condition.clone(),
        has_env_label: r.labels.contains_key("env") || r.labels.contains_key("environment"),
        ..Default::default()
    }
}

/// Extract facts from a maintenance resource (SQL/Redis/AlloyDB).
pub fn facts_from_ma(m: &MaResource) -> Facts {
    let healthy = matches!(
        m.status.to_ascii_uppercase().as_str(),
        "RUNNABLE" | "READY" | "RUNNING" | "ACTIVE"
    );
    Facts {
        kind: format!("{:?} instance", m.service),
        name: m.name.clone(),
        project: m.project.clone(),
        location: m.location.clone(),
        status: m.status.clone(),
        healthy,
        service: Some(m.service),
        current_version: m.current_version.clone(),
        latest_version: m.latest_version.clone(),
        scheduled_start: m.scheduled_start.clone(),
        window_set: m.window_day.is_some() && m.window_hour.is_some(),
        has_env_label: false,
        ..Default::default()
    }
}

/// Extract facts from a CAI asset (generic).
pub fn facts_from_cai(a: &CaiAsset) -> Facts {
    let healthy = matches!(
        a.state.to_ascii_uppercase().as_str(),
        "ACTIVE" | "READY" | "RUNNING" | "RUNNABLE"
    );
    Facts {
        kind: a.asset_type.clone(),
        name: a.name.clone(),
        project: a.project.clone(),
        location: a.location.clone(),
        status: a.state.clone(),
        healthy,
        has_env_label: a.labels.contains_key("env") || a.labels.contains_key("environment"),
        ..Default::default()
    }
}

/// Apply deterministic rules and return findings ranked most-severe first.
///
/// `now` (RFC3339) enables overdue-maintenance detection; pass None to skip it.
pub fn explain(
    facts: &Facts,
    logs: &[LogEntry],
    alerts: &[Alert],
    now: Option<&str>,
) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    let mut push =
        |severity, code: &'static str, title: String, detail: String, recommendation: String| {
            out.push(Finding {
                severity,
                code,
                title,
                detail,
                recommendation,
            });
        };

    if !facts.healthy {
        push(
            Severity::Critical,
            "not-healthy",
            format!("{} is not healthy", facts.kind),
            format!("status: {}", facts.status),
            "Inspect the resource (Enter) and recent logs (M).".into(),
        );
    }
    if let Some(cond) = &facts.terminal_condition {
        push(
            Severity::Critical,
            "terminal-condition",
            "Terminal condition reported".into(),
            cond.clone(),
            "Read the condition message; the rollout likely failed.".into(),
        );
    }
    if facts.reconciling {
        push(
            Severity::Info,
            "reconciling",
            "Rollout in progress".into(),
            "The resource is reconciling a new revision.".into(),
            "Wait for the rollout to settle, then re-check.".into(),
        );
    }
    if !facts.is_job && facts.min_instances == Some(0) {
        push(
            Severity::Warning,
            "cold-starts",
            "Minimum instances is 0 (cold starts)".into(),
            "Requests after idle pay a cold-start latency penalty.".into(),
            "Set min instances >= 1 for latency-sensitive services (s).".into(),
        );
    }
    if let Some(ingress) = &facts.ingress {
        if ingress.to_ascii_uppercase().contains("ALL") {
            push(
                Severity::Warning,
                "public-ingress",
                "Ingress allows all traffic (public)".into(),
                format!("ingress = {ingress}"),
                "Restrict to internal or internal-and-cloud-lb if not public-facing.".into(),
            );
        }
    }

    for a in alerts {
        if alert_firing(&a.state) {
            push(
                Severity::Critical,
                "alert-firing",
                format!("Alert firing: {}", a.policy_name),
                if a.summary.is_empty() {
                    a.condition_name.clone()
                } else {
                    a.summary.clone()
                },
                "Open the investigation board (I) to correlate traces and logs.".into(),
            );
        }
    }

    let errors: Vec<&LogEntry> = logs
        .iter()
        .filter(|l| is_error_severity(&l.severity))
        .collect();
    if !errors.is_empty() {
        let latest = errors[0].message.chars().take(160).collect::<String>();
        push(
            Severity::Warning,
            "error-logs",
            format!("{} error log entries", errors.len()),
            latest,
            "Inspect the log tail (M) or investigate error groups (I).".into(),
        );
    }

    if facts.service.is_some() {
        if let (Some(cur), Some(latest)) = (&facts.current_version, &facts.latest_version) {
            if cur != latest {
                push(
                    Severity::Info,
                    "update-available",
                    "Maintenance update available".into(),
                    format!("{cur} -> {latest}"),
                    "Apply the latest maintenance version (u).".into(),
                );
            }
        }
        if let Some(start) = &facts.scheduled_start {
            let overdue = now.map(|n| start.as_str() < n).unwrap_or(false);
            push(
                if overdue {
                    Severity::Warning
                } else {
                    Severity::Info
                },
                "maintenance-scheduled",
                if overdue {
                    "Maintenance overdue".into()
                } else {
                    "Maintenance scheduled".into()
                },
                format!("scheduled start: {start}"),
                "Reschedule (r) or apply during the next window.".into(),
            );
        }
        if !facts.window_set {
            push(
                Severity::Info,
                "no-window",
                "No maintenance window set".into(),
                "Updates may apply at arbitrary times.".into(),
                "Set a maintenance window (w) to control timing.".into(),
            );
        }
    }

    if !facts.has_env_label && !facts.kind.is_empty() {
        push(
            Severity::Info,
            "missing-env-label",
            "Missing env label".into(),
            "No env/environment label found.".into(),
            "Add an env label for governance and mode inference.".into(),
        );
    }

    out.sort_by(|a, b| a.severity.cmp(&b.severity).then(a.code.cmp(b.code)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloudrun::RunKind;
    use serde_json::json;

    fn run(min: Option<i64>, ingress: Option<&str>, ready: bool, job: bool) -> RunResource {
        RunResource {
            project: "p".into(),
            location: "l".into(),
            name: "svc".into(),
            full_name: "projects/p/locations/l/services/svc".into(),
            kind: if job { RunKind::Job } else { RunKind::Service },
            uri: None,
            min_instances: min,
            max_instances: Some(10),
            cpu: None,
            memory: None,
            concurrency: None,
            ingress: ingress.map(|s| s.into()),
            vpc_egress: None,
            vpc_connector: None,
            vpc_subnet: None,
            latest_ready_revision: if ready {
                Some("svc-00001".into())
            } else {
                None
            },
            reconciling: false,
            terminal_condition: None,
            labels: [("env".to_string(), "pro".to_string())]
                .into_iter()
                .collect(),
            etag: None,
            raw: json!({}),
        }
    }

    fn codes(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|x| x.code).collect()
    }

    #[test]
    fn healthy_run_no_critical() {
        let f = explain(
            &facts_from_run(&run(
                Some(2),
                Some("INGRESS_TRAFFIC_INTERNAL_ONLY"),
                true,
                false,
            )),
            &[],
            &[],
            None,
        );
        assert!(!f.iter().any(|x| x.severity == Severity::Critical));
        assert!(!codes(&f).contains(&"cold-starts"));
    }

    #[test]
    fn cold_starts_and_public_ingress() {
        let f = explain(
            &facts_from_run(&run(Some(0), Some("INGRESS_TRAFFIC_ALL"), true, false)),
            &[],
            &[],
            None,
        );
        let c = codes(&f);
        assert!(c.contains(&"cold-starts"));
        assert!(c.contains(&"public-ingress"));
    }

    #[test]
    fn job_min_zero_no_cold_start() {
        let f = explain(
            &facts_from_run(&run(Some(0), None, true, true)),
            &[],
            &[],
            None,
        );
        assert!(!codes(&f).contains(&"cold-starts"));
    }

    #[test]
    fn not_ready_is_critical() {
        let f = explain(
            &facts_from_run(&run(Some(1), None, false, false)),
            &[],
            &[],
            None,
        );
        assert!(codes(&f).contains(&"not-healthy"));
        assert_eq!(f[0].severity, Severity::Critical);
    }

    #[test]
    fn firing_alert_is_critical() {
        let a = Alert {
            name: "n".into(),
            state: "OPEN".into(),
            policy_name: "high-5xx".into(),
            condition_name: "c".into(),
            start_time: "t".into(),
            end_time: String::new(),
            resource_type: "cloud_run_revision".into(),
            resource_labels: Default::default(),
            summary: "5xx rate > 1%".into(),
        };
        let f = explain(
            &facts_from_run(&run(Some(1), None, true, false)),
            &[],
            &[a],
            None,
        );
        assert!(codes(&f).contains(&"alert-firing"));
        assert_eq!(f[0].severity, Severity::Critical);
    }

    #[test]
    fn closed_alert_ignored() {
        let a = Alert {
            name: "n".into(),
            state: "CLOSED".into(),
            policy_name: "p".into(),
            condition_name: "c".into(),
            start_time: "t".into(),
            end_time: "t".into(),
            resource_type: "x".into(),
            resource_labels: Default::default(),
            summary: String::new(),
        };
        let f = explain(
            &facts_from_run(&run(Some(1), None, true, false)),
            &[],
            &[a],
            None,
        );
        assert!(!codes(&f).contains(&"alert-firing"));
    }

    #[test]
    fn error_logs_counted() {
        let logs = vec![
            LogEntry {
                timestamp: "t".into(),
                severity: "ERROR".into(),
                message: "boom".into(),
                log_name: "l".into(),
                resource_type: "x".into(),
                resource_labels: Default::default(),
            },
            LogEntry {
                timestamp: "t".into(),
                severity: "INFO".into(),
                message: "ok".into(),
                log_name: "l".into(),
                resource_type: "x".into(),
                resource_labels: Default::default(),
            },
        ];
        let f = explain(
            &facts_from_run(&run(Some(1), None, true, false)),
            &logs,
            &[],
            None,
        );
        let e = f.iter().find(|x| x.code == "error-logs").unwrap();
        assert!(e.title.contains("1 error"));
    }

    #[test]
    fn ma_update_and_window_and_overdue() {
        let m = MaResource {
            service: ServiceKind::Sql,
            project: "p".into(),
            location: "l".into(),
            name: "db".into(),
            full_name: "f".into(),
            window_day: None,
            window_hour: None,
            update_track: None,
            current_version: Some("PG_16_1".into()),
            available_versions: vec!["PG_16_2".into()],
            latest_version: Some("PG_16_2".into()),
            scheduled_start: Some("2020-01-01T00:00:00Z".into()),
            state: Some("RUNNABLE".into()),
            status: "RUNNABLE".into(),
            database_version: None,
            tier: None,
            memory_size_gb: None,
            raw: json!({}),
        };
        let f = explain(&facts_from_ma(&m), &[], &[], Some("2026-01-01T00:00:00Z"));
        let c = codes(&f);
        assert!(c.contains(&"update-available"));
        assert!(c.contains(&"no-window"));
        assert!(c.contains(&"maintenance-scheduled"));
        assert!(
            f.iter()
                .find(|x| x.code == "maintenance-scheduled")
                .unwrap()
                .title
                .contains("overdue")
        );
    }

    #[test]
    fn ranked_critical_first() {
        let f = explain(
            &facts_from_run(&run(Some(0), Some("INGRESS_TRAFFIC_ALL"), false, false)),
            &[],
            &[],
            None,
        );
        assert_eq!(f[0].severity, Severity::Critical);
        assert!(f.windows(2).all(|w| w[0].severity <= w[1].severity));
    }

    #[test]
    fn cai_inactive_critical() {
        let a = CaiAsset {
            asset_type: "sqladmin.googleapis.com/Instance".into(),
            project: "p".into(),
            location: "l".into(),
            name: "db".into(),
            display_name: "db".into(),
            full_name: "f".into(),
            state: "STOPPED".into(),
            labels: Default::default(),
            raw: json!({}),
        };
        let f = explain(&facts_from_cai(&a), &[], &[], None);
        assert!(codes(&f).contains(&"not-healthy"));
    }
}
