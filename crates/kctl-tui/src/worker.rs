//! Background load/apply workers: async tasks on the single event loop (no threads).
//!
//! Loads resolve the CRM scope then stream discovery for the active view,
//! forwarding progress as gen-tagged AppEvents. Applies run planned mutations
//! with live LRO OperationEvent forwarding. CancellationToken drops stale work.

use std::collections::BTreeMap;
use std::sync::Arc;

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use kctl_core::scope::ScopeSpec;
use kctl_gcp::{GcpClient, ScopeResolver};
use kctl_resources::cloudrun::{RunMutation, RunResource};
use kctl_resources::maintenance::MaMutation;
use kctl_resources::{
    ApplyOptions, CaiAdapter, CaiFilter, CloudRunAdapter, DiscoveryEvent, MaResource,
    MaintenanceAdapter, ResourceAdapter, RunFilter, ServiceKind,
};

use crate::app::{AppEvent, Row, ViewKind};

/// Spawn a scope+discovery load for the active view.
pub fn spawn_load(
    client: Arc<GcpClient>,
    spec: ScopeSpec,
    mode_map: BTreeMap<String, String>,
    view: ViewKind,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let tree = match ScopeResolver::new(&client).resolve(&spec, &mode_map).await {
            Ok(tree) => tree,
            Err(e) => {
                let _ = tx
                    .send(AppEvent::Error {
                        generation,
                        message: format!("scope: {e}"),
                    })
                    .await;
                return;
            }
        };
        if cancel.is_cancelled() {
            return;
        }
        let _ = tx
            .send(AppEvent::ScopeResolved {
                generation,
                tree: tree.clone(),
            })
            .await;

        let (disc_tx, mut disc_rx) = mpsc::channel::<DiscoveryEvent>(64);
        let fwd_tx = tx.clone();
        let fwd_cancel = cancel.clone();
        let forwarder = tokio::spawn(async move {
            while let Some(ev) = disc_rx.recv().await {
                if fwd_cancel.is_cancelled() {
                    break;
                }
                let mapped = match ev {
                    DiscoveryEvent::Chunk { project, items } => AppEvent::DiscoveryChunk {
                        generation,
                        root: project,
                        added: items,
                    },
                    DiscoveryEvent::Warning { scope, message } => {
                        AppEvent::Log(format!("[warning] {scope}: {message}"))
                    }
                    DiscoveryEvent::Done { total } => {
                        AppEvent::Log(format!("discovery done: {total} items"))
                    }
                    _ => continue,
                };
                let _ = fwd_tx.send(mapped).await;
            }
        });

        let result: Result<(Vec<Row>, Vec<String>), kctl_gcp::GcpApiError> = match view {
            ViewKind::Run => {
                let adapter = CloudRunAdapter::new();
                adapter
                    .discover(&client, &tree, &RunFilter::default(), Some(&disc_tx))
                    .await
                    .map(|b| (b.items.into_iter().map(Row::Run).collect(), b.warnings))
            }
            ViewKind::Cai => {
                let adapter = CaiAdapter::default();
                adapter
                    .discover(&client, &tree, &CaiFilter::default(), Some(&disc_tx))
                    .await
                    .map(|b| (b.items.into_iter().map(Row::Cai).collect(), b.warnings))
            }
            _ => {
                let service = view.service().expect("sql/redis/alloydb view");
                let adapter = MaintenanceAdapter::new(service);
                adapter
                    .discover(
                        &client,
                        &tree,
                        &kctl_resources::MaFilter::default(),
                        Some(&disc_tx),
                    )
                    .await
                    .map(|b| (b.items.into_iter().map(Row::Ma).collect(), b.warnings))
            }
        };
        drop(disc_tx);
        let _ = forwarder.await;
        if cancel.is_cancelled() {
            return;
        }
        match result {
            Ok((rows, warnings)) => {
                let _ = tx
                    .send(AppEvent::DiscoveryDone {
                        generation,
                        rows,
                        warnings,
                    })
                    .await;
            }
            Err(e) => {
                let _ = tx
                    .send(AppEvent::Error {
                        generation,
                        message: format!("discovery: {e}"),
                    })
                    .await;
            }
        }
    });
}

/// Spawn a confirmed mutation apply with live LRO event forwarding.
pub fn spawn_apply(
    client: Arc<GcpClient>,
    service: ServiceKind,
    targets: Vec<MaResource>,
    mutation: MaMutation,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let (ops_tx, mut ops_rx) = mpsc::channel(64);
        let fwd_tx = tx.clone();
        let forwarder = tokio::spawn(async move {
            while let Some(op) = ops_rx.recv().await {
                let _ = fwd_tx.send(AppEvent::Operation(op)).await;
            }
        });
        let adapter = MaintenanceAdapter::new(service);
        let result = adapter
            .apply_mutation(
                &client,
                &targets,
                &mutation,
                ApplyOptions::default(),
                ops_tx,
            )
            .await;
        let _ = forwarder.await;
        if cancel.is_cancelled() {
            return;
        }
        match result {
            Ok(report) => {
                let _ = tx.send(AppEvent::ApplyDone { generation, report }).await;
            }
            Err(e) => {
                let _ = tx
                    .send(AppEvent::Error {
                        generation,
                        message: format!("apply: {e}"),
                    })
                    .await;
            }
        }
    });
}

/// Spawn a confirmed Cloud Run mutation apply with live LRO event forwarding.
pub fn spawn_apply_run(
    client: Arc<GcpClient>,
    targets: Vec<RunResource>,
    mutation: RunMutation,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let (ops_tx, mut ops_rx) = mpsc::channel(64);
        let fwd_tx = tx.clone();
        let forwarder = tokio::spawn(async move {
            while let Some(op) = ops_rx.recv().await {
                let _ = fwd_tx.send(AppEvent::Operation(op)).await;
            }
        });
        let adapter = CloudRunAdapter::new();
        let result = adapter
            .apply_mutation(
                &client,
                &targets,
                &mutation,
                ApplyOptions::default(),
                ops_tx,
            )
            .await;
        let _ = forwarder.await;
        if cancel.is_cancelled() {
            return;
        }
        match result {
            Ok(report) => {
                let _ = tx.send(AppEvent::ApplyDone { generation, report }).await;
            }
            Err(e) => {
                let _ = tx
                    .send(AppEvent::Error {
                        generation,
                        message: format!("apply: {e}"),
                    })
                    .await;
            }
        }
    });
}

/// Spawn a monitoring fetch (curated metrics + log tail) for one resource.
pub fn spawn_monitor(
    client: Arc<GcpClient>,
    target: kctl_resources::observability::ObsTarget,
    range: kctl_resources::observability::Range,
    severity: Option<String>,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let (mon_base, log_base) = kctl_resources::observability::default_bases();
        let now = jiff::Timestamp::now();
        let (metrics, logs) = tokio::join!(
            kctl_resources::observability::fetch_metrics(&client, &mon_base, &target, range, now),
            kctl_resources::observability::fetch_logs(
                &client,
                &log_base,
                &target,
                severity.as_deref(),
                None,
                100
            ),
        );
        if cancel.is_cancelled() {
            return;
        }
        let _ = tx
            .send(AppEvent::MonitorData {
                generation,
                metrics: metrics.unwrap_or_default(),
                logs: logs.unwrap_or_default(),
            })
            .await;
    });
}

/// Spawn an investigation gather (alerts + error groups + traces) for a resource.
pub fn spawn_investigate(
    client: Arc<GcpClient>,
    target: kctl_resources::observability::ObsTarget,
    range: kctl_resources::observability::Range,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let bases = kctl_resources::investigate::InvestigateBases::default();
        let now = jiff::Timestamp::now();
        let svc = target.labels.get("service_name").cloned();
        let res = kctl_resources::investigate::investigate(
            &client,
            &bases,
            &target,
            range,
            now,
            svc.as_deref(),
            None,
        )
        .await;
        if cancel.is_cancelled() {
            return;
        }
        if let Ok(data) = res {
            let _ = tx
                .send(AppEvent::InvestigateData { generation, data })
                .await;
        }
    });
}

/// Spawn a trace drill: span waterfall + logs correlated by trace id.
pub fn spawn_drill_trace(
    client: Arc<GcpClient>,
    project: String,
    trace_id: String,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let detail = kctl_gcp::trace::get_trace(
            &client,
            &kctl_gcp::trace::trace_api_base(),
            &project,
            &trace_id,
        )
        .await;
        let filter = format!("trace=\"projects/{project}/traces/{trace_id}\"");
        let logs = kctl_gcp::logging::list_entries(
            &client,
            &kctl_gcp::logging::logging_api_base(),
            &project,
            &filter,
            "timestamp asc",
            200,
        )
        .await
        .unwrap_or_default();
        if cancel.is_cancelled() {
            return;
        }
        if let Ok(detail) = detail {
            let _ = tx
                .send(AppEvent::InvestigateDrillData {
                    generation,
                    drill: crate::app::InvestigateDrill::Trace { detail, logs },
                })
                .await;
        }
    });
}

/// Spawn an error-group drill: ERROR logs matching the group's message text.
pub fn spawn_drill_group_logs(
    client: Arc<GcpClient>,
    target: kctl_resources::observability::ObsTarget,
    name: String,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let logs = kctl_resources::observability::fetch_logs(
            &client,
            &kctl_gcp::logging::logging_api_base(),
            &target,
            Some("ERROR"),
            Some(&name),
            200,
        )
        .await
        .unwrap_or_default();
        if cancel.is_cancelled() {
            return;
        }
        let _ = tx
            .send(AppEvent::InvestigateDrillData {
                generation,
                drill: crate::app::InvestigateDrill::GroupLogs { name, logs },
            })
            .await;
    });
}
