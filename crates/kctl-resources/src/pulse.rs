//! Pulse: an at-a-glance health summary aggregated from an [`Investigation`].
//!
//! Pure (no I/O, no terminal): collapses the correlated signals — firing alerts,
//! error groups, slow traces — into a single health verdict plus headline counts.
//! Powers the TUI Pulse dashboard (`P` in the investigation board).

use serde::{Deserialize, Serialize};

use crate::explain::alert_firing;
use crate::investigate::Investigation;

/// Overall health verdict, most-severe first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Health {
    Critical,
    Degraded,
    Healthy,
}

/// Latency at or above which a trace counts as slow (milliseconds).
pub const SLOW_TRACE_MS: f64 = 1000.0;

/// Aggregated health signals for one resource/window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Pulse {
    pub health: Health,
    pub firing_alerts: usize,
    pub error_groups: usize,
    pub error_occurrences: i64,
    pub slow_traces: usize,
    pub slowest_ms: f64,
    pub top_error: Option<String>,
    pub top_alert: Option<String>,
    pub tracing_available: bool,
    pub error_reporting_available: bool,
}

/// Collapse an [`Investigation`] into a [`Pulse`] health summary.
pub fn pulse(inv: &Investigation) -> Pulse {
    let firing: Vec<_> = inv
        .alerts
        .iter()
        .filter(|a| alert_firing(&a.state))
        .collect();
    let error_occurrences: i64 = inv.error_groups.iter().map(|g| g.count).sum();
    let slow_traces = inv
        .traces
        .iter()
        .filter(|t| t.latency_ms >= SLOW_TRACE_MS)
        .count();
    let slowest_ms = inv.traces.iter().map(|t| t.latency_ms).fold(0.0, f64::max);
    let health = if !firing.is_empty() {
        Health::Critical
    } else if error_occurrences > 0 || slow_traces > 0 {
        Health::Degraded
    } else {
        Health::Healthy
    };
    Pulse {
        health,
        firing_alerts: firing.len(),
        error_groups: inv.error_groups.len(),
        error_occurrences,
        slow_traces,
        slowest_ms,
        top_error: inv.error_groups.first().map(|g| g.name.clone()),
        top_alert: firing.first().map(|a| a.policy_name.clone()),
        tracing_available: inv.tracing_available,
        error_reporting_available: inv.error_reporting_available,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::investigate::{GroupSource, TriageGroup};
    use kctl_gcp::monitoring::Alert;
    use kctl_gcp::trace::TraceSummary;
    use std::collections::BTreeMap;

    fn alert(state: &str, policy: &str) -> Alert {
        Alert {
            name: policy.into(),
            state: state.into(),
            policy_name: policy.into(),
            condition_name: String::new(),
            start_time: String::new(),
            end_time: String::new(),
            resource_type: String::new(),
            resource_labels: BTreeMap::new(),
            summary: String::new(),
        }
    }
    fn group(name: &str, count: i64) -> TriageGroup {
        TriageGroup {
            name: name.into(),
            count,
            services: vec![],
            first_seen: String::new(),
            last_seen: String::new(),
            source: GroupSource::Logs,
            trend: vec![],
        }
    }
    fn trace(ms: f64) -> TraceSummary {
        TraceSummary {
            trace_id: "t".into(),
            root_name: "op".into(),
            latency_ms: ms,
            start: String::new(),
            span_count: 1,
        }
    }
    fn inv(
        alerts: Vec<Alert>,
        groups: Vec<TriageGroup>,
        traces: Vec<TraceSummary>,
    ) -> Investigation {
        Investigation {
            target_display: "run/api".into(),
            project: "p".into(),
            window_label: "1h".into(),
            alerts,
            error_groups: groups,
            traces,
            tracing_available: true,
            error_reporting_available: true,
        }
    }

    #[test]
    fn empty_investigation_is_healthy() {
        let p = pulse(&inv(vec![], vec![], vec![]));
        assert_eq!(p.health, Health::Healthy);
        assert_eq!(p.firing_alerts, 0);
        assert_eq!(p.error_occurrences, 0);
        assert_eq!(p.slow_traces, 0);
        assert_eq!(p.slowest_ms, 0.0);
        assert!(p.top_error.is_none());
        assert!(p.top_alert.is_none());
    }

    #[test]
    fn firing_alert_is_critical() {
        let p = pulse(&inv(vec![alert("OPEN", "cpu-high")], vec![], vec![]));
        assert_eq!(p.health, Health::Critical);
        assert_eq!(p.firing_alerts, 1);
        assert_eq!(p.top_alert.as_deref(), Some("cpu-high"));
    }

    #[test]
    fn closed_alert_does_not_count() {
        let p = pulse(&inv(vec![alert("CLOSED", "old")], vec![], vec![]));
        assert_eq!(p.health, Health::Healthy);
        assert_eq!(p.firing_alerts, 0);
    }

    #[test]
    fn errors_only_is_degraded() {
        let p = pulse(&inv(
            vec![],
            vec![group("NullPointerException", 42), group("Timeout", 8)],
            vec![],
        ));
        assert_eq!(p.health, Health::Degraded);
        assert_eq!(p.error_groups, 2);
        assert_eq!(p.error_occurrences, 50);
        assert_eq!(p.top_error.as_deref(), Some("NullPointerException"));
    }

    #[test]
    fn slow_traces_counted_and_slowest_picked() {
        let p = pulse(&inv(
            vec![],
            vec![],
            vec![trace(200.0), trace(1500.0), trace(3000.0)],
        ));
        assert_eq!(p.health, Health::Degraded);
        assert_eq!(p.slow_traces, 2);
        assert_eq!(p.slowest_ms, 3000.0);
    }

    #[test]
    fn fast_traces_stay_healthy() {
        let p = pulse(&inv(vec![], vec![], vec![trace(50.0), trace(999.0)]));
        assert_eq!(p.health, Health::Healthy);
        assert_eq!(p.slow_traces, 0);
    }
}
