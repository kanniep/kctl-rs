//! Observability engine: curated per-service metric sets + resource-scoped log
//! filters, fetched via the shared async GcpClient (Cloud Monitoring v3 +
//! Cloud Logging v2). Powers the TUI drill-down pane and the CLI metrics/logs.

use std::collections::BTreeMap;
use std::sync::Arc;

use futures::future::join_all;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use kctl_gcp::logging::{LogEntry, list_entries, logging_api_base};
use kctl_gcp::monitoring::{TimeSeriesQuery, monitoring_api_base, query_time_series};

pub use kctl_gcp::monitoring::MetricPoint;
use kctl_gcp::{GcpApiError, GcpClient};

use crate::cloudrun::{RunKind, RunResource};
use crate::maintenance::{MaResource, ServiceKind};

/// Service family for observability (matches the explorer views).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ObsService {
    Run,
    Sql,
    Redis,
    AlloyDb,
}

/// One curated metric definition (no MQL required of the operator).
#[derive(Debug, Clone)]
pub struct MetricDef {
    pub key: &'static str,
    pub metric_type: &'static str,
    pub title: &'static str,
    pub unit: &'static str,
    pub aligner: &'static str,
    pub reducer: &'static str,
}

const RUN_METRICS: &[MetricDef] = &[
    MetricDef {
        key: "requests",
        metric_type: "run.googleapis.com/request_count",
        title: "Requests",
        unit: "req",
        aligner: "ALIGN_SUM",
        reducer: "REDUCE_SUM",
    },
    MetricDef {
        key: "latency_p99",
        metric_type: "run.googleapis.com/request_latencies",
        title: "Latency p99",
        unit: "ms",
        aligner: "ALIGN_PERCENTILE_99",
        reducer: "REDUCE_MEAN",
    },
    MetricDef {
        key: "instances",
        metric_type: "run.googleapis.com/container/instance_count",
        title: "Instances",
        unit: "inst",
        aligner: "ALIGN_MEAN",
        reducer: "REDUCE_SUM",
    },
    MetricDef {
        key: "cpu",
        metric_type: "run.googleapis.com/container/cpu/utilizations",
        title: "CPU",
        unit: "%",
        aligner: "ALIGN_MEAN",
        reducer: "REDUCE_MEAN",
    },
    MetricDef {
        key: "memory",
        metric_type: "run.googleapis.com/container/memory/utilizations",
        title: "Memory",
        unit: "%",
        aligner: "ALIGN_MEAN",
        reducer: "REDUCE_MEAN",
    },
];
const SQL_METRICS: &[MetricDef] = &[
    MetricDef {
        key: "cpu",
        metric_type: "cloudsql.googleapis.com/database/cpu/utilization",
        title: "CPU",
        unit: "%",
        aligner: "ALIGN_MEAN",
        reducer: "REDUCE_MEAN",
    },
    MetricDef {
        key: "memory",
        metric_type: "cloudsql.googleapis.com/database/memory/utilization",
        title: "Memory",
        unit: "%",
        aligner: "ALIGN_MEAN",
        reducer: "REDUCE_MEAN",
    },
    MetricDef {
        key: "disk",
        metric_type: "cloudsql.googleapis.com/database/disk/utilization",
        title: "Disk",
        unit: "%",
        aligner: "ALIGN_MEAN",
        reducer: "REDUCE_MEAN",
    },
    MetricDef {
        key: "connections",
        metric_type: "cloudsql.googleapis.com/database/postgresql/num_backends",
        title: "Connections",
        unit: "conn",
        aligner: "ALIGN_MEAN",
        reducer: "REDUCE_MEAN",
    },
];
const REDIS_METRICS: &[MetricDef] = &[
    MetricDef {
        key: "memory",
        metric_type: "redis.googleapis.com/instance/memory/usage",
        title: "Memory",
        unit: "B",
        aligner: "ALIGN_MEAN",
        reducer: "REDUCE_MEAN",
    },
    MetricDef {
        key: "clients",
        metric_type: "redis.googleapis.com/instance/clients/connected",
        title: "Clients",
        unit: "conn",
        aligner: "ALIGN_MEAN",
        reducer: "REDUCE_MEAN",
    },
    MetricDef {
        key: "hit_ratio",
        metric_type: "redis.googleapis.com/instance/stats/cache_hit_ratio",
        title: "Cache hit",
        unit: "%",
        aligner: "ALIGN_MEAN",
        reducer: "REDUCE_MEAN",
    },
    MetricDef {
        key: "cpu",
        metric_type: "redis.googleapis.com/instance/cpu/utilization",
        title: "CPU",
        unit: "%",
        aligner: "ALIGN_MEAN",
        reducer: "REDUCE_MEAN",
    },
];
const ALLOYDB_METRICS: &[MetricDef] = &[
    MetricDef {
        key: "cpu",
        metric_type: "alloydb.googleapis.com/instance/cpu/utilization",
        title: "CPU",
        unit: "%",
        aligner: "ALIGN_MEAN",
        reducer: "REDUCE_MEAN",
    },
    MetricDef {
        key: "memory",
        metric_type: "alloydb.googleapis.com/instance/memory/utilization",
        title: "Memory",
        unit: "%",
        aligner: "ALIGN_MEAN",
        reducer: "REDUCE_MEAN",
    },
    MetricDef {
        key: "connections",
        metric_type: "alloydb.googleapis.com/instance/postgresql/num_backends",
        title: "Connections",
        unit: "conn",
        aligner: "ALIGN_MEAN",
        reducer: "REDUCE_MEAN",
    },
];

/// Curated metric set for a service.
pub fn metric_set(service: ObsService) -> &'static [MetricDef] {
    match service {
        ObsService::Run => RUN_METRICS,
        ObsService::Sql => SQL_METRICS,
        ObsService::Redis => REDIS_METRICS,
        ObsService::AlloyDb => ALLOYDB_METRICS,
    }
}

/// A monitored resource: project + monitored-resource type + label selectors.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObsTarget {
    pub project: String,
    pub location: String,
    pub resource_type: String,
    pub labels: BTreeMap<String, String>,
    pub display: String,
    pub service: ObsService,
}

impl ObsTarget {
    /// Build the Monitoring/Logging resource filter clause.
    pub fn resource_filter(&self) -> String {
        let mut f = format!("resource.type=\"{}\"", self.resource_type);
        for (k, v) in &self.labels {
            f.push_str(&format!(" AND resource.labels.{k}=\"{v}\""));
        }
        f
    }
}

/// Derive a monitoring target from a Cloud Run Service/Job.
pub fn target_from_run(r: &RunResource) -> ObsTarget {
    let mut labels = BTreeMap::new();
    let resource_type = match r.kind {
        RunKind::Service => {
            labels.insert("service_name".into(), r.name.clone());
            "cloud_run_revision"
        }
        RunKind::Job => {
            labels.insert("job_name".into(), r.name.clone());
            "cloud_run_job"
        }
    };
    labels.insert("location".into(), r.location.clone());
    ObsTarget {
        project: r.project.clone(),
        location: r.location.clone(),
        resource_type: resource_type.into(),
        labels,
        display: format!("{}/{}", r.project, r.name),
        service: ObsService::Run,
    }
}

/// Derive a monitoring target from a maintenance resource (SQL/Redis/AlloyDB).
pub fn target_from_ma(r: &MaResource) -> ObsTarget {
    let mut labels = BTreeMap::new();
    let (resource_type, service) = match r.service {
        ServiceKind::Sql => {
            labels.insert("database_id".into(), format!("{}:{}", r.project, r.name));
            ("cloudsql_database", ObsService::Sql)
        }
        ServiceKind::Redis => {
            labels.insert("instance_id".into(), r.name.clone());
            labels.insert("region".into(), r.location.clone());
            ("redis_instance", ObsService::Redis)
        }
        ServiceKind::AlloyDb => {
            labels.insert("cluster_id".into(), r.name.clone());
            labels.insert("location".into(), r.location.clone());
            ("alloydb_instance", ObsService::AlloyDb)
        }
    };
    ObsTarget {
        project: r.project.clone(),
        location: r.location.clone(),
        resource_type: resource_type.into(),
        labels,
        display: format!("{}/{}", r.project, r.name),
        service,
    }
}

/// Selectable chart time range (drives interval + alignment period).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Range {
    H1,
    H6,
    D1,
    D7,
    D30,
}

impl Range {
    pub fn seconds(self) -> i64 {
        match self {
            Self::H1 => 3600,
            Self::H6 => 21_600,
            Self::D1 => 86_400,
            Self::D7 => 604_800,
            Self::D30 => 2_592_000,
        }
    }
    pub fn alignment(self) -> &'static str {
        match self {
            Self::H1 => "60s",
            Self::H6 => "300s",
            Self::D1 => "600s",
            Self::D7 => "3600s",
            Self::D30 => "86400s",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::H1 => "1h",
            Self::H6 => "6h",
            Self::D1 => "24h",
            Self::D7 => "7d",
            Self::D30 => "30d",
        }
    }
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_lowercase().as_str() {
            "1h" | "h1" => Ok(Self::H1),
            "6h" | "h6" => Ok(Self::H6),
            "24h" | "1d" | "d1" => Ok(Self::D1),
            "7d" | "d7" => Ok(Self::D7),
            "30d" | "d30" => Ok(Self::D30),
            other => Err(format!("invalid range {other:?} (1h|6h|24h|7d|30d)")),
        }
    }
    pub fn next(self) -> Self {
        match self {
            Self::H1 => Self::H6,
            Self::H6 => Self::D1,
            Self::D1 => Self::D7,
            Self::D7 => Self::D30,
            Self::D30 => Self::H1,
        }
    }
    pub fn prev(self) -> Self {
        match self {
            Self::H1 => Self::D30,
            Self::H6 => Self::H1,
            Self::D1 => Self::H6,
            Self::D7 => Self::D1,
            Self::D30 => Self::D7,
        }
    }
}

/// One fetched metric ready for charting.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricSeries {
    pub key: String,
    pub title: String,
    pub unit: String,
    pub points: Vec<MetricPoint>,
    pub current: Option<f64>,
}

/// Fetch all curated metrics for a target over a range (concurrent, bounded).
pub async fn fetch_metrics(
    client: &GcpClient,
    mon_base: &str,
    target: &ObsTarget,
    range: Range,
    now: jiff::Timestamp,
) -> Result<Vec<MetricSeries>, GcpApiError> {
    let defs = metric_set(target.service);
    let end = now;
    let start = jiff::Timestamp::from_second(now.as_second() - range.seconds())
        .map_err(|e| GcpApiError::transport(format!("range: {e}")))?;
    let end_s = end.to_string();
    let start_s = start.to_string();
    let sem = Arc::new(Semaphore::new(4));
    let futs = defs.iter().map(|def| {
        let sem = sem.clone();
        let filter = format!(
            "metric.type=\"{}\" AND {}",
            def.metric_type,
            target.resource_filter()
        );
        let project = target.project.clone();
        let start_s = start_s.clone();
        let end_s = end_s.clone();
        async move {
            let _permit = sem.acquire().await.expect("semaphore closed");
            let q = TimeSeriesQuery {
                project: &project,
                filter: &filter,
                start: &start_s,
                end: &end_s,
                alignment_period: range.alignment(),
                aligner: def.aligner,
                reducer: Some(def.reducer),
            };
            let series = query_time_series(client, mon_base, &q).await?;
            let points = series.first().map(|s| s.points.clone()).unwrap_or_default();
            let current = points.last().map(|p| p.value);
            Ok::<_, GcpApiError>(MetricSeries {
                key: def.key.to_string(),
                title: def.title.to_string(),
                unit: def.unit.to_string(),
                points,
                current,
            })
        }
    });
    let results = join_all(futs).await;
    results.into_iter().collect()
}

/// Build a Cloud Logging filter for a target (+ optional severity floor / text).
pub fn log_filter(target: &ObsTarget, severity: Option<&str>, text: Option<&str>) -> String {
    let mut f = target.resource_filter();
    if let Some(sev) = severity
        && !sev.trim().is_empty()
    {
        f.push_str(&format!(" AND severity>={}", sev.trim().to_uppercase()));
    }
    if let Some(t) = text
        && !t.trim().is_empty()
    {
        f.push_str(&format!(" AND \"{}\"", t.trim()));
    }
    f
}

/// Fetch the most recent log entries for a target.
pub async fn fetch_logs(
    client: &GcpClient,
    log_base: &str,
    target: &ObsTarget,
    severity: Option<&str>,
    text: Option<&str>,
    limit: usize,
) -> Result<Vec<LogEntry>, GcpApiError> {
    let filter = log_filter(target, severity, text);
    list_entries(
        client,
        log_base,
        &target.project,
        &filter,
        "timestamp desc",
        limit,
    )
    .await
}

/// Convenience bases (env-overridable) for callers that don't inject endpoints.
pub fn default_bases() -> (String, String) {
    (monitoring_api_base(), logging_api_base())
}
