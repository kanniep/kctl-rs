//! Background load/apply workers: async tasks on the single event loop (no threads).
//!
//! Loads resolve the CRM scope then stream discovery for the active view,
//! forwarding progress as gen-tagged AppEvents. Applies run planned mutations
//! with live LRO OperationEvent forwarding. CancellationToken drops stale work.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use kctl_core::scope::{ScopeSpec, ScopeTree};
use kctl_gcp::iam::RoleParent;
use kctl_gcp::{GcpClient, ScopeResolver};
use kctl_resources::cloudrun::{RunMutation, RunResource};
use kctl_resources::iam::{
    IamAdapter, IamFilter, IamMutationPlan, IamPolicyMutation, IamRoleMutation, IamRoleMutationPlan,
};
use kctl_resources::maintenance::MaMutation;
use kctl_resources::{
    ApplyOptions, CaiAdapter, CaiFilter, CloudRunAdapter, DiscoveryEvent, MaResource,
    MaintenanceAdapter, ResourceAdapter, RunFilter, ServiceKind,
};

use crate::app::{AppEvent, IamPlanKind, Row, ViewKind};

/// Spawn an accessible-scope search for the interactive scope picker modal.
pub fn spawn_accessible_scopes(
    client: Arc<GcpClient>,
    mode_map: BTreeMap<String, String>,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let res = ScopeResolver::new(&client)
            .resolve(&ScopeSpec::accessible(), &mode_map)
            .await
            .map_err(|e| e.to_string());
        if cancel.is_cancelled() {
            return;
        }
        let _ = tx
            .send(AppEvent::AccessibleScopesLoaded {
                generation,
                tree: res,
            })
            .await;
    });
}

/// Parameters for one scope+discovery load.
pub struct LoadRequest {
    pub spec: ScopeSpec,
    pub mode_map: BTreeMap<String, String>,
    /// Session-cached scope tree: skips CRM resolution entirely.
    pub cached: Option<ScopeTree>,
    pub view: ViewKind,
    pub generation: u64,
}

/// In-flight scope resolution (kept alive while early discovery runs).
type ResolveFut<'a> =
    Pin<Box<dyn Future<Output = Result<ScopeTree, kctl_gcp::GcpApiError>> + Send + 'a>>;

/// Spawn a scope+discovery load for the active view.
///
/// cached reuses a session-resolved ScopeTree (zero CRM calls). Otherwise the
/// resolver streams partial trees: discovery starts on the first usable tree
/// (early) while the full hierarchy finishes in the background and arrives as
/// ScopeTreeUpdated (scope pane refresh + project-number to ID remap).
pub fn spawn_load(
    client: Arc<GcpClient>,
    req: LoadRequest,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    let LoadRequest {
        spec,
        mode_map,
        cached,
        view,
        generation,
    } = req;
    tokio::spawn(async move {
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

        let resolver = ScopeResolver::new(&client);
        let (ptx, mut prx) = mpsc::channel::<ScopeTree>(4);
        let mut resolve_fut: Option<ResolveFut<'_>> = None;
        let mut early = false;
        let mut full_tree: Option<ScopeTree> = None;
        let tree = if let Some(t) = cached {
            let _ = tx
                .send(AppEvent::ScopeResolved {
                    generation,
                    tree: t.clone(),
                })
                .await;
            t
        } else {
            resolve_fut = Some(Box::pin(resolver.resolve_with_progress(
                &spec,
                &mode_map,
                Some(&ptx),
            )));
            let mut first: Option<ScopeTree> = None;
            loop {
                tokio::select! {
                    r = resolve_fut.as_mut().expect("resolve future alive") => {
                        match r {
                            Ok(t) => {
                                full_tree = Some(t.clone());
                                if first.is_none() {
                                    let _ = tx
                                        .send(AppEvent::ScopeResolved { generation, tree: t })
                                        .await;
                                }
                            }
                            Err(e) => {
                                let _ = tx
                                    .send(AppEvent::Error {
                                        generation,
                                        message: format!("scope: {e}"),
                                    })
                                    .await;
                                drop(disc_tx);
                                let _ = forwarder.await;
                                return;
                            }
                        }
                        break;
                    }
                    p = prx.recv() => {
                        if let Some(t) = p
                            && first.is_none()
                        {
                            first = Some(t.clone());
                            let _ = tx
                                .send(AppEvent::ScopeResolved { generation, tree: t })
                                .await;
                            break;
                        }
                    }
                }
            }
            match first {
                Some(t) => {
                    early = true;
                    t
                }
                None => full_tree
                    .clone()
                    .expect("resolve finished without progress"),
            }
        };
        if cancel.is_cancelled() {
            drop(disc_tx);
            let _ = forwarder.await;
            return;
        }

        // Discovery runs concurrently with the remainder of scope resolution.
        let disc_client = client.clone();
        let disc_tree = tree.clone();
        let disc_cancel = cancel.clone();
        let discovery = tokio::spawn(async move {
            discover_rows(disc_client, disc_tree, view, Some(disc_tx), disc_cancel).await
        });

        if early && let Some(f) = resolve_fut.as_mut() {
            match f.await {
                Ok(t) => {
                    full_tree = Some(t.clone());
                    let _ = tx
                        .send(AppEvent::ScopeTreeUpdated {
                            generation,
                            tree: t,
                        })
                        .await;
                }
                Err(e) => {
                    let _ = tx
                        .send(AppEvent::Error {
                            generation,
                            message: format!("scope: {e}"),
                        })
                        .await;
                }
            }
        }

        let mut result = discovery.await.expect("discovery task");
        if cancel.is_cancelled() {
            let _ = forwarder.await;
            return;
        }
        // Early org/folder roots hit session-cached CAI denial: only the full
        // tree's per-project fan-out can list resources — redo discovery.
        if early
            && matches!(&result, Ok((rows, _)) if rows.is_empty())
            && !tree.cai_roots.is_empty()
            && tree
                .cai_roots
                .iter()
                .all(|r| client.is_cai_denied(&r.as_path()))
            && let Some(t) = &full_tree
        {
            result = discover_rows(client.clone(), t.clone(), view, None, cancel.clone()).await;
        }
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

/// Discover rows for one view against a resolved (or partial) scope tree.
async fn discover_rows(
    client: Arc<GcpClient>,
    tree: ScopeTree,
    view: ViewKind,
    events: Option<mpsc::Sender<DiscoveryEvent>>,
    cancel: CancellationToken,
) -> Result<(Vec<Row>, Vec<String>), kctl_gcp::GcpApiError> {
    if cancel.is_cancelled() {
        return Ok((vec![], vec![]));
    }
    let ev = events.as_ref();
    match view {
        ViewKind::Run => {
            let adapter = CloudRunAdapter::new();
            adapter
                .discover(&client, &tree, &RunFilter::default(), ev)
                .await
                .map(|b| (b.items.into_iter().map(Row::Run).collect(), b.warnings))
        }
        ViewKind::Cai => {
            let adapter = CaiAdapter::default();
            adapter
                .discover(&client, &tree, &CaiFilter::default(), ev)
                .await
                .map(|b| (b.items.into_iter().map(Row::Cai).collect(), b.warnings))
        }
        ViewKind::Iam | ViewKind::Secrets => Ok((vec![], vec![])),
        _ => {
            let service = view.service().expect("sql/redis/alloydb view");
            let adapter = MaintenanceAdapter::new(service);
            adapter
                .discover(&client, &tree, &kctl_resources::MaFilter::default(), ev)
                .await
                .map(|b| (b.items.into_iter().map(Row::Ma).collect(), b.warnings))
        }
    }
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

/// Resolve the scope tree for the IAM view (reusing a cached tree when present).
pub fn spawn_iam_load(
    client: Arc<GcpClient>,
    spec: ScopeSpec,
    mode_map: BTreeMap<String, String>,
    cached: Option<ScopeTree>,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let tree = if let Some(t) = cached {
            let _ = tx
                .send(AppEvent::ScopeResolved {
                    generation,
                    tree: t.clone(),
                })
                .await;
            t
        } else {
            let resolved = ScopeResolver::new(&client)
                .resolve_with_progress(&spec, &mode_map, None)
                .await;
            if cancel.is_cancelled() {
                return;
            }
            match resolved {
                Ok(t) => {
                    let _ = tx
                        .send(AppEvent::ScopeResolved {
                            generation,
                            tree: t.clone(),
                        })
                        .await;
                    t
                }
                Err(e) => {
                    let message = format!("iam scope: {e}");
                    let _ = tx
                        .send(AppEvent::Error {
                            generation,
                            message,
                        })
                        .await;
                    let _ = tx
                        .send(AppEvent::IamBindingsLoaded {
                            generation,
                            bindings: vec![],
                            error: Some("scope resolution failed".into()),
                        })
                        .await;
                    let _ = tx
                        .send(AppEvent::IamRolesLoaded {
                            generation,
                            roles: vec![],
                            error: Some("scope resolution failed".into()),
                        })
                        .await;
                    return;
                }
            }
        };
        if cancel.is_cancelled() {
            return;
        }
        let adapter = IamAdapter::with_default_endpoints(client.clone());
        let bindings_res = adapter
            .discover_bindings(&spec, &IamFilter::default(), None)
            .await;
        if cancel.is_cancelled() {
            return;
        }
        let (bindings, bindings_err) = match bindings_res {
            Ok(b) => (b, None),
            Err(e) => (vec![], Some(e.to_string())),
        };
        let _ = tx
            .send(AppEvent::IamBindingsLoaded {
                generation,
                bindings,
                error: bindings_err,
            })
            .await;

        let mut parents: Vec<RoleParent> = Vec::new();
        if let Some(org) = &spec.org {
            parents.push(RoleParent::organization(org.clone()));
        }
        for p in &spec.projects {
            parents.push(RoleParent::project(p.clone()));
        }
        if parents.is_empty() {
            for root in &tree.roots {
                match root.kind {
                    kctl_core::scope::NodeKind::Org => {
                        parents.push(RoleParent::organization(root.id.clone()));
                    }
                    kctl_core::scope::NodeKind::Project => {
                        parents.push(RoleParent::project(root.id.clone()));
                    }
                    _ => {}
                }
            }
        }
        let roles_res = adapter.list_roles(&parents, true, false).await;
        if cancel.is_cancelled() {
            return;
        }
        let (roles, roles_err) = match roles_res {
            Ok(r) => (r, None),
            Err(e) => (vec![], Some(e.to_string())),
        };
        let _ = tx
            .send(AppEvent::IamRolesLoaded {
                generation,
                roles,
                error: roles_err,
            })
            .await;
    });
}

/// Build the principal access dossier in a background task.
#[allow(clippy::too_many_arguments)]
pub fn spawn_iam_dossier(
    client: Arc<GcpClient>,
    member: String,
    spec: ScopeSpec,
    bindings: Vec<kctl_resources::iam::IamBindingRecord>,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let adapter = IamAdapter::with_default_endpoints(client);
        let res = adapter
            .build_principal_dossier(&member, &spec, &bindings, true, true)
            .await
            .map_err(|e| e.to_string());
        if cancel.is_cancelled() {
            return;
        }
        let _ = tx
            .send(AppEvent::IamDossierLoaded {
                generation,
                member,
                result: res,
            })
            .await;
    });
}

/// Plan an IAM policy mutation across concrete targets.
pub fn spawn_iam_plan_policy(
    client: Arc<GcpClient>,
    targets: Vec<kctl_gcp::iam::IamScopeTarget>,
    mutation: IamPolicyMutation,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let adapter = IamAdapter::with_default_endpoints(client);
        let res = adapter
            .plan_policy_mutations(&targets, &mutation)
            .await
            .map(IamPlanKind::Policy)
            .map_err(|e| e.to_string());
        if cancel.is_cancelled() {
            return;
        }
        let _ = tx
            .send(AppEvent::IamPlanReady {
                generation,
                result: res,
            })
            .await;
    });
}

/// Plan an IAM role mutation.
pub fn spawn_iam_plan_role(
    client: Arc<GcpClient>,
    mutation: IamRoleMutation,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let adapter = IamAdapter::with_default_endpoints(client);
        let res = adapter
            .plan_role_mutations(&mutation)
            .await
            .map(IamPlanKind::Role)
            .map_err(|e| e.to_string());
        if cancel.is_cancelled() {
            return;
        }
        let _ = tx
            .send(AppEvent::IamPlanReady {
                generation,
                result: res,
            })
            .await;
    });
}

/// Apply a confirmed IAM policy mutation plan (dry_run = false).
pub fn spawn_iam_apply_policy(
    client: Arc<GcpClient>,
    title: String,
    plan: IamMutationPlan,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let adapter = IamAdapter::with_default_endpoints(client);
        let opts = crate::app::iam::confirmed_apply_options();
        let res = adapter
            .apply_policy_mutations(&plan, &opts, None)
            .await
            .map_err(|e| e.to_string());
        if cancel.is_cancelled() {
            return;
        }
        let _ = tx
            .send(AppEvent::IamApplyDone {
                generation,
                title,
                result: res,
            })
            .await;
    });
}

/// Apply a confirmed IAM role mutation plan (dry_run = false).
pub fn spawn_iam_apply_role(
    client: Arc<GcpClient>,
    title: String,
    plan: IamRoleMutationPlan,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let adapter = IamAdapter::with_default_endpoints(client);
        let opts = crate::app::iam::confirmed_apply_options();
        let res = adapter
            .apply_role_mutations(&plan, &opts, None)
            .await
            .map_err(|e| e.to_string());
        if cancel.is_cancelled() {
            return;
        }
        let _ = tx
            .send(AppEvent::IamApplyDone {
                generation,
                title,
                result: res,
            })
            .await;
    });
}

/// Spawn a monitoring fetch (curated metrics + log tail) for one resource.
/// Fetch or incrementally tail Cloud Logging entries for the full-screen logs view.
#[allow(clippy::too_many_arguments)]
pub fn spawn_logs(
    client: Arc<GcpClient>,
    target: kctl_resources::observability::ObsTarget,
    severity: Option<String>,
    since: Option<String>,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let (_, log_base) = kctl_resources::observability::default_bases();
        let mut filter =
            kctl_resources::observability::log_filter(&target, severity.as_deref(), None);
        let append = since.is_some();
        let poll_ts = jiff::Timestamp::now().to_string();
        if let Some(ts) = since {
            filter.push_str(&format!(" AND timestamp>\"{ts}\""));
        } else {
            // Bound initial query to the last 24h so Cloud Logging does not
            // scan the full 30-day retention window (~5s -> <300ms).
            let start = jiff::Timestamp::now() - jiff::SignedDuration::from_hours(24);
            filter.push_str(&format!(" AND timestamp>=\"{start}\""));
        }
        let (order, limit) = if append {
            ("timestamp asc", 100)
        } else {
            ("timestamp desc", 200)
        };
        let res = kctl_gcp::logging::list_entries(
            &client,
            &log_base,
            &target.project,
            &filter,
            order,
            limit,
        )
        .await;
        if cancel.is_cancelled() {
            return;
        }
        let (entries, error) = match res {
            Ok(mut v) => {
                if !append {
                    v.reverse(); // chronological oldest -> newest for tailing
                }
                (v, None)
            }
            Err(e) => (Vec::new(), Some(e.to_string())),
        };
        let _ = tx
            .send(AppEvent::LogsLoaded {
                generation,
                append,
                entries,
                poll_ts,
                error,
            })
            .await;
    });
}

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

/// Spawn a per-resource explain gather (logs + alerts -> ranked findings).
pub fn spawn_explain(
    client: Arc<GcpClient>,
    facts: kctl_resources::explain::Facts,
    target: kctl_resources::observability::ObsTarget,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let (mon_base, log_base) = kctl_resources::observability::default_bases();
        let (logs, alerts) = tokio::join!(
            kctl_resources::observability::fetch_logs(&client, &log_base, &target, None, None, 200),
            kctl_gcp::monitoring::list_alerts(&client, &mon_base, &target.project, None, 100),
        );
        if cancel.is_cancelled() {
            return;
        }
        let findings = kctl_resources::explain::explain(
            &facts,
            &logs.unwrap_or_default(),
            &alerts.unwrap_or_default(),
            None,
        );
        let _ = tx
            .send(AppEvent::ExplainData {
                generation,
                findings,
            })
            .await;
    });
}

/// Spawn AI narration streaming for the explain modal (A key).
pub fn spawn_ai_explain(
    client: kctl_ai::Client,
    facts: kctl_resources::explain::Facts,
    findings: Vec<kctl_resources::explain::Finding>,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let msgs = kctl_ai::explain::ai_prompt(&facts, &findings);
        let resp = match client.chat_stream(&msgs, &[]).await {
            Ok(r) => r,
            Err(e) => {
                let _ = tx
                    .send(AppEvent::AiError {
                        generation,
                        message: e.to_string(),
                    })
                    .await;
                return;
            }
        };
        use futures::StreamExt;
        let mut stream = kctl_ai::provider::content_stream_with(resp, client.backend());
        while let Some(chunk) = stream.next().await {
            if cancel.is_cancelled() {
                return;
            }
            match chunk {
                Ok(text) => {
                    let _ = tx.send(AppEvent::AiChunk { generation, text }).await;
                }
                Err(e) => {
                    let _ = tx
                        .send(AppEvent::AiError {
                            generation,
                            message: e.to_string(),
                        })
                        .await;
                    return;
                }
            }
        }
        let _ = tx.send(AppEvent::AiDone { generation }).await;
    });
}

/// Spawn a multi-turn streaming tool-calling agent run, forwarding all progress
/// events in strict order and returning staged dry-run proposals on completion.
#[allow(clippy::too_many_arguments)]
pub fn spawn_agent(
    ai: kctl_ai::Client,
    gcp: Arc<GcpClient>,
    messages: Vec<kctl_ai::Message>,
    context: kctl_ai::AgentContext,
    opts: kctl_ai::AgentOptions,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let tools = kctl_ai::gcp_tools();
        let exec = kctl_ai::GcpTools::with_context(gcp, context);

        let (prog_tx, mut prog_rx) = mpsc::unbounded_channel::<kctl_ai::AgentProgress>();
        let forward_tx = tx.clone();
        let forward_cancel = cancel.clone();
        let forwarder = tokio::spawn(async move {
            while let Some(progress) = prog_rx.recv().await {
                if forward_cancel.is_cancelled() {
                    break;
                }
                if forward_tx
                    .send(AppEvent::AgentProgress {
                        generation,
                        progress,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        let cb_cancel = cancel.clone();
        let maybe_result = tokio::select! {
            biased;
            _ = cancel.cancelled() => None,
            res = kctl_ai::run_agent(&ai, messages, &tools, &exec, opts, move |p| {
                if !cb_cancel.is_cancelled() {
                    let _ = prog_tx.send(p);
                }
            }) => Some(res),
        };
        let _ = forwarder.await;

        let Some(result) = maybe_result else {
            return;
        };
        if cancel.is_cancelled() {
            return;
        }
        match result {
            Ok(report) => {
                let proposals = exec.take_proposals();
                let _ = tx
                    .send(AppEvent::AgentDone {
                        generation,
                        report,
                        proposals,
                    })
                    .await;
            }
            Err(e) => {
                let _ = tx
                    .send(AppEvent::AgentError {
                        generation,
                        message: e.to_string(),
                    })
                    .await;
            }
        }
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
/// Spawn a GCS bucket listing for a project.
pub fn spawn_gcs_buckets(
    client: Arc<GcpClient>,
    project: String,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let buckets = kctl_gcp::storage::list_buckets(
            &client,
            &kctl_gcp::storage::storage_api_base(),
            &project,
        )
        .await
        .unwrap_or_default();
        if cancel.is_cancelled() {
            return;
        }
        let _ = tx
            .send(AppEvent::GcsBuckets {
                generation,
                buckets,
            })
            .await;
    });
}

/// Spawn one folder level of a GCS bucket.
pub fn spawn_gcs_objects(
    client: Arc<GcpClient>,
    bucket: String,
    prefix: String,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let listing = kctl_gcp::storage::list_objects(
            &client,
            &kctl_gcp::storage::storage_api_base(),
            &bucket,
            &prefix,
        )
        .await
        .unwrap_or_default();
        if cancel.is_cancelled() {
            return;
        }
        let _ = tx
            .send(AppEvent::GcsObjects {
                generation,
                bucket,
                prefix,
                listing,
            })
            .await;
    });
}

/// Download a GCS object to the local downloads dir.
pub fn spawn_gcs_download(
    client: Arc<GcpClient>,
    bucket: String,
    object: String,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let result = async {
            let bytes = kctl_gcp::storage::download_object(
                &client,
                &kctl_gcp::storage::storage_api_base(),
                &bucket,
                &object,
            )
            .await
            .map_err(|e| e.to_string())?;
            let dir = std::env::var("KCTL_DOWNLOAD_DIR")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|_| std::env::temp_dir().join("kctl-downloads"));
            tokio::fs::create_dir_all(&dir)
                .await
                .map_err(|e| e.to_string())?;
            let fname = object.rsplit('/').next().unwrap_or("object");
            let path = dir.join(fname);
            tokio::fs::write(&path, &bytes)
                .await
                .map_err(|e| e.to_string())?;
            Ok::<String, String>(path.display().to_string())
        }
        .await;
        if cancel.is_cancelled() {
            return;
        }
        let _ = tx.send(AppEvent::GcsDownload { generation, result }).await;
    });
}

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

/// Resolve scope and discover Secret Manager inventory + versions (metadata only).
///
/// SECURITY: Strictly metadata-only — NEVER calls `access_secret_version`.
pub fn spawn_secrets_load(
    client: Arc<GcpClient>,
    spec: ScopeSpec,
    mode_map: BTreeMap<String, String>,
    cached: Option<ScopeTree>,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let tree = if let Some(t) = cached {
            let _ = tx
                .send(AppEvent::ScopeResolved {
                    generation,
                    tree: t.clone(),
                })
                .await;
            t
        } else {
            let resolved = ScopeResolver::new(&client)
                .resolve_with_progress(&spec, &mode_map, None)
                .await;
            if cancel.is_cancelled() {
                return;
            }
            match resolved {
                Ok(t) => {
                    let _ = tx
                        .send(AppEvent::ScopeResolved {
                            generation,
                            tree: t.clone(),
                        })
                        .await;
                    t
                }
                Err(e) => {
                    let message = format!("secrets scope: {e}");
                    let _ = tx
                        .send(AppEvent::SecretsLoaded {
                            generation,
                            items: vec![],
                            warnings: vec![],
                            error: Some(message),
                        })
                        .await;
                    return;
                }
            }
        };
        if cancel.is_cancelled() {
            return;
        }
        let (ev_tx, mut ev_rx) = mpsc::channel::<DiscoveryEvent>(64);
        let fwd_tx = tx.clone();
        let fwd_cancel = cancel.child_token();
        let fwd = tokio::spawn(async move {
            while let Some(ev) = ev_rx.recv().await {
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
                        AppEvent::Log(format!("secrets discovery done: {total} items"))
                    }
                    _ => continue,
                };
                let _ = fwd_tx.send(mapped).await;
            }
        });
        let adapter = kctl_resources::secrets::SecretAdapter::new(client);
        let res = adapter
            .discover(
                &tree,
                &kctl_resources::secrets::SecretFilter::default(),
                true,
                Some(ev_tx),
            )
            .await;
        let _ = fwd.await;
        if cancel.is_cancelled() {
            return;
        }
        match res {
            Ok(batch) => {
                let _ = tx
                    .send(AppEvent::SecretsLoaded {
                        generation,
                        items: batch.items,
                        warnings: batch.warnings,
                        error: None,
                    })
                    .await;
            }
            Err(e) => {
                let _ = tx
                    .send(AppEvent::SecretsLoaded {
                        generation,
                        items: vec![],
                        warnings: vec![],
                        error: Some(e.to_string()),
                    })
                    .await;
            }
        }
    });
}

/// Refresh version metadata for a single secret (strictly metadata-only).
pub fn spawn_secret_versions_load(
    client: Arc<GcpClient>,
    project: String,
    secret_id: String,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let base = kctl_gcp::secrets::secretmanager_api_base();
        let res = kctl_gcp::secrets::list_versions(&client, &base, &project, &secret_id)
            .await
            .map_err(|e| e.to_string());
        if cancel.is_cancelled() {
            return;
        }
        let _ = tx
            .send(AppEvent::SecretVersionsLoaded {
                generation,
                project,
                secret_id,
                result: res,
            })
            .await;
    });
}

/// Explicitly fetch a single secret version payload via `access_secret_version`.
///
/// SECURITY: Invoked ONLY from an explicit user reveal action, never during
/// discovery or table browsing. Cancelled responses drop the `SecretPayload`
/// immediately (zeroing its bytes via `Drop`).
pub fn spawn_secret_access(
    client: Arc<GcpClient>,
    project: String,
    secret_id: String,
    version_id: String,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let base = kctl_gcp::secrets::secretmanager_api_base();
        let res = kctl_gcp::secrets::access_secret_version(
            &client,
            &base,
            &project,
            &secret_id,
            &version_id,
        )
        .await
        .map_err(|e| e.to_string());
        if cancel.is_cancelled() {
            drop(res);
            return;
        }
        let _ = tx
            .send(AppEvent::SecretPayloadLoaded {
                generation,
                project,
                secret_id,
                version_id,
                result: res,
            })
            .await;
    });
}

/// Compute a dry-run `SecretMutationPlan` asynchronously.
pub fn spawn_secrets_plan(
    client: Arc<GcpClient>,
    ops: Vec<kctl_resources::secrets::SecretMutation>,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let adapter = kctl_resources::secrets::SecretAdapter::new(client);
        let res = adapter
            .plan_secret_mutations(ops)
            .await
            .map_err(|e| e.to_string());
        if cancel.is_cancelled() {
            return;
        }
        let _ = tx
            .send(AppEvent::SecretsPlanReady {
                generation,
                result: res,
            })
            .await;
    });
}

/// Maximum Secret Manager payload size supported by GCP (64 KiB).
const MAX_SECRET_PAYLOAD_BYTES: usize = 64 * 1024;

/// Read a local file via `tokio::fs::read` and compute an `AddVersion` dry-run plan.
///
/// The resulting diff carries only SHA-256 + byte length — never raw payload bytes.
pub fn spawn_secrets_plan_add_version_file(
    client: Arc<GcpClient>,
    project: String,
    secret_id: String,
    path: String,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let bytes = match tokio::fs::read(&path).await {
            Ok(b) => b,
            Err(e) => {
                if !cancel.is_cancelled() {
                    let _ = tx
                        .send(AppEvent::SecretsPlanReady {
                            generation,
                            result: Err(format!("read {path}: {e}")),
                        })
                        .await;
                }
                return;
            }
        };
        if bytes.is_empty() {
            if !cancel.is_cancelled() {
                let _ = tx
                    .send(AppEvent::SecretsPlanReady {
                        generation,
                        result: Err(format!("file {path} is empty")),
                    })
                    .await;
            }
            return;
        }
        if bytes.len() > MAX_SECRET_PAYLOAD_BYTES {
            let len = bytes.len();
            drop(bytes);
            if !cancel.is_cancelled() {
                let _ = tx
                    .send(AppEvent::SecretsPlanReady {
                        generation,
                        result: Err(format!(
                            "file {path} is {len} bytes (exceeds Secret Manager 64 KiB limit)"
                        )),
                    })
                    .await;
            }
            return;
        }
        let payload = kctl_gcp::secrets::SecretPayload::new(bytes);
        let op = kctl_resources::secrets::SecretMutation::AddVersion {
            project,
            secret_id,
            payload,
        };
        let adapter = kctl_resources::secrets::SecretAdapter::new(client);
        let res = adapter
            .plan_secret_mutations(vec![op])
            .await
            .map_err(|e| e.to_string());
        if cancel.is_cancelled() {
            return;
        }
        let _ = tx
            .send(AppEvent::SecretsPlanReady {
                generation,
                result: res,
            })
            .await;
    });
}

/// Apply a confirmed `SecretMutationPlan` and emit `AppEvent::ApplyDone`.
pub fn spawn_secrets_apply(
    client: Arc<GcpClient>,
    plan: kctl_resources::secrets::SecretMutationPlan,
    generation: u64,
    tx: mpsc::Sender<AppEvent>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let adapter = kctl_resources::secrets::SecretAdapter::new(client);
        let opts = ApplyOptions::default();
        let report = match adapter.apply_secret_mutations(&plan, &opts).await {
            Ok(r) => r,
            Err(e) => {
                let mut counts = std::collections::BTreeMap::new();
                counts.insert("ERROR".to_string(), 1);
                kctl_resources::BatchMutationReport {
                    service: "secrets".to_string(),
                    counts,
                    results: vec![serde_json::json!({"status": "ERROR", "error": e.to_string()})],
                    warnings: vec![e.to_string()],
                    ..Default::default()
                }
            }
        };
        if cancel.is_cancelled() {
            return;
        }
        let _ = tx.send(AppEvent::ApplyDone { generation, report }).await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::InvestigateDrill;
    use kctl_gcp::{GcpClient, TokenProvider};
    use kctl_resources::ServiceKind;
    use kctl_resources::cloudrun::{RunMutation, parse_run_service};
    use kctl_resources::maintenance::{MaMutation, parse_sql_instance};
    use kctl_resources::observability::{Range, target_from_run};
    use serde_json::json;
    use std::time::Duration;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn recv_until(
        rx: &mut mpsc::Receiver<AppEvent>,
        pred: impl Fn(&AppEvent) -> bool,
    ) -> Vec<AppEvent> {
        let mut evs = vec![];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(500), rx.recv()).await {
                Ok(Some(ev)) => {
                    let done = pred(&ev);
                    evs.push(ev);
                    if done {
                        break;
                    }
                }
                _ => break,
            }
        }
        evs
    }

    fn run_target() -> kctl_resources::observability::ObsTarget {
        let r = parse_run_service(
            "app-pro",
            &json!({"name": "projects/app-pro/locations/asia-southeast1/services/api", "template": {"scaling": {"minInstanceCount": 2}}}),
        );
        target_from_run(&r)
    }

    // One test sets the endpoint env vars (process-global) to avoid parallel races.
    #[tokio::test]
    async fn workers_emit_typed_events() {
        let server = MockServer::start().await;
        unsafe {
            std::env::set_var("KCTL_RUN_ENDPOINT", format!("{}/run", server.uri()));
            std::env::set_var("KCTL_SQL_ENDPOINT", format!("{}/sql", server.uri()));
            std::env::set_var("KCTL_MONITORING_ENDPOINT", format!("{}/mon", server.uri()));
            std::env::set_var("KCTL_LOGGING_ENDPOINT", format!("{}/log", server.uri()));
            std::env::set_var("KCTL_TRACE_ENDPOINT", format!("{}/trace", server.uri()));
            std::env::set_var(
                "KCTL_ERRORREPORTING_ENDPOINT",
                format!("{}/er", server.uri()),
            );
            std::env::set_var("KCTL_CAI_ENDPOINT", server.uri());
            std::env::set_var("KCTL_CRM_ENDPOINT", server.uri());
        }
        let client = Arc::new(
            GcpClient::new(Arc::new(TokenProvider::static_token("t")), None)
                .await
                .unwrap(),
        );
        let cancel = CancellationToken::new();

        // --- spawn_apply_run: PATCH + v2 LRO -> Operation + ApplyDone ---
        Mock::given(method("PATCH"))
            .and(path(
                "/run/projects/app-pro/locations/asia-southeast1/services/api",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                json!({"name": "projects/app-pro/locations/asia-southeast1/operations/op1"}),
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/run/projects/app-pro/locations/asia-southeast1/operations/op1",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"done": true})))
            .mount(&server)
            .await;
        let (tx, mut rx) = mpsc::channel(64);
        let target = parse_run_service(
            "app-pro",
            &json!({"name": "projects/app-pro/locations/asia-southeast1/services/api", "etag": "e1", "template": {"scaling": {"minInstanceCount": 2, "maxInstanceCount": 10}}}),
        );
        spawn_apply_run(
            client.clone(),
            vec![target],
            RunMutation::Scale {
                min: Some(0),
                max: Some(20),
            },
            1,
            tx,
            cancel.child_token(),
        );
        let evs = recv_until(&mut rx, |e| matches!(e, AppEvent::ApplyDone { .. })).await;
        assert!(evs.iter().any(|e| matches!(e, AppEvent::Operation(_))));
        assert!(evs.iter().any(|e| matches!(e, AppEvent::ApplyDone { generation: 1, report } if report.counts.get("scaled") == Some(&1))));

        // --- spawn_apply (MA): SQL PATCH + LRO -> ApplyDone ---
        Mock::given(method("PATCH"))
            .and(path("/sql/projects/app-pro/instances/db0"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"name": "operations/op2"})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/sql/projects/app-pro/operations/op2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "DONE"})))
            .mount(&server)
            .await;
        let (tx, mut rx) = mpsc::channel(64);
        let ma = parse_sql_instance(
            "app-pro",
            &json!({"name": "db0", "region": "asia-southeast1", "maintenanceVersion": "PG_16_1", "availableMaintenanceVersions": ["PG_16_1", "PG_16_2"]}),
        );
        spawn_apply(
            client.clone(),
            ServiceKind::Sql,
            vec![ma],
            MaMutation::ApplyLatest,
            2,
            tx,
            cancel.child_token(),
        );
        let evs = recv_until(&mut rx, |e| matches!(e, AppEvent::ApplyDone { .. })).await;
        assert!(
            evs.iter()
                .any(|e| matches!(e, AppEvent::ApplyDone { generation: 2, .. }))
        );

        // --- spawn_monitor: metrics + logs -> MonitorData ---
        Mock::given(method("GET")).and(path("/mon/projects/app-pro/timeSeries"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"timeSeries": [{"metric": {"type": "m"}, "resource": {"type": "r"}, "points": [{"interval": {"endTime": "2023-11-14T22:13:20Z"}, "value": {"doubleValue": 5.0}}]}]}))).mount(&server).await;
        Mock::given(method("POST")).and(path("/log/entries:list"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"entries": [{"timestamp": "t", "severity": "ERROR", "textPayload": "boom"}]}))).mount(&server).await;
        let (tx, mut rx) = mpsc::channel(64);
        spawn_monitor(
            client.clone(),
            run_target(),
            Range::H1,
            None,
            3,
            tx,
            cancel.child_token(),
        );
        let evs = recv_until(&mut rx, |e| matches!(e, AppEvent::MonitorData { .. })).await;
        assert!(evs.iter().any(|e| matches!(e, AppEvent::MonitorData { generation: 3, metrics, logs } if !metrics.is_empty() && !logs.is_empty())));

        // --- spawn_investigate: alerts + ER + traces -> InvestigateData ---
        Mock::given(method("GET"))
            .and(path("/mon/projects/app-pro/alerts"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"alerts": [{"name": "a", "state": "OPEN"}]})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET")).and(path("/er/projects/app-pro/groupStats"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"errorGroupStats": [{"group": {"groupId": "g", "name": "err"}, "count": 3}]}))).mount(&server).await;
        Mock::given(method("GET")).and(path("/trace/projects/app-pro/traces"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"traces": [{"traceId": "tid", "spans": [{"spanId": "1", "name": "/api", "startTime": "2023-11-14T22:13:20Z", "endTime": "2023-11-14T22:13:22Z"}]}]}))).mount(&server).await;
        let (tx, mut rx) = mpsc::channel(64);
        spawn_investigate(
            client.clone(),
            run_target(),
            Range::H1,
            4,
            tx,
            cancel.child_token(),
        );
        let evs = recv_until(&mut rx, |e| matches!(e, AppEvent::InvestigateData { .. })).await;
        assert!(evs.iter().any(|e| matches!(e, AppEvent::InvestigateData { generation: 4, data } if data.error_reporting_available && !data.error_groups.is_empty())));

        // --- spawn_drill_trace: waterfall + correlated logs -> InvestigateDrillData::Trace ---
        Mock::given(method("GET")).and(path("/trace/projects/app-pro/traces/tid"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"traceId": "tid", "spans": [{"spanId": "1", "name": "/api", "startTime": "2023-11-14T22:13:20Z", "endTime": "2023-11-14T22:13:22Z"}]}))).mount(&server).await;
        let (tx, mut rx) = mpsc::channel(64);
        spawn_drill_trace(
            client.clone(),
            "app-pro".into(),
            "tid".into(),
            5,
            tx,
            cancel.child_token(),
        );
        let evs = recv_until(&mut rx, |e| {
            matches!(e, AppEvent::InvestigateDrillData { .. })
        })
        .await;
        assert!(evs.iter().any(|e| matches!(e, AppEvent::InvestigateDrillData { generation: 5, drill: InvestigateDrill::Trace { detail, .. } } if detail.spans.len() == 1)));

        // --- spawn_drill_group_logs: ERROR logs -> InvestigateDrillData::GroupLogs ---
        let (tx, mut rx) = mpsc::channel(64);
        spawn_drill_group_logs(
            client.clone(),
            run_target(),
            "boom".into(),
            6,
            tx,
            cancel.child_token(),
        );
        let evs = recv_until(&mut rx, |e| {
            matches!(e, AppEvent::InvestigateDrillData { .. })
        })
        .await;
        assert!(evs.iter().any(|e| matches!(e, AppEvent::InvestigateDrillData { generation: 6, drill: InvestigateDrill::GroupLogs { name, .. } } if name == "boom")));

        // --- spawn_load: CRM project resolve + run wildcard lists -> ScopeResolved + DiscoveryDone ---
        Mock::given(method("GET"))
            .and(path("/v3/projects/app-pro"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "projectId": "app-pro", "name": "projects/123", "displayName": "App Pro",
                "state": "ACTIVE", "labels": {}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/run/projects/app-pro/locations/-/services"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"services": [{
                    "name": "projects/app-pro/locations/asia-southeast1/services/api",
                    "template": {"scaling": {"minInstanceCount": 1}}
                }]})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/run/projects/app-pro/locations/-/jobs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"jobs": []})))
            .mount(&server)
            .await;
        let (tx, mut rx) = mpsc::channel(64);
        let spec = ScopeSpec {
            projects: vec!["app-pro".into()],
            ..Default::default()
        };
        spawn_load(
            client.clone(),
            LoadRequest {
                spec: spec.clone(),
                mode_map: BTreeMap::new(),
                cached: None,
                view: ViewKind::Run,
                generation: 8,
            },
            tx,
            cancel.child_token(),
        );
        let evs = recv_until(&mut rx, |e| matches!(e, AppEvent::DiscoveryDone { .. })).await;
        assert!(evs.iter().any(|e| matches!(e, AppEvent::ScopeResolved { generation: 8, tree } if tree.projects.len() == 1)));
        assert!(evs.iter().any(
            |e| matches!(e, AppEvent::DiscoveryDone { generation: 8, rows, .. } if rows.len() == 1)
        ));

        // --- spawn_load with a cached tree: discovery without any CRM call ---
        let crm_only = MockServer::start().await;
        let prev_crm = std::env::var("KCTL_CRM_ENDPOINT").unwrap();
        unsafe { std::env::set_var("KCTL_CRM_ENDPOINT", crm_only.uri()) };
        let (tx, mut rx) = mpsc::channel(64);
        let cached_tree = ScopeTree {
            projects: vec![kctl_core::scope::ProjectNode {
                project_id: "app-pro".into(),
                project_number: "123".into(),
                display_name: "app-pro".into(),
                parent: None,
                ancestry_path: vec![],
                ancestry_ids: vec![],
                labels: BTreeMap::new(),
                inferred_mode: None,
            }],
            cai_roots: vec![kctl_core::scope::CaiScope::Project("app-pro".into())],
            ..Default::default()
        };
        spawn_load(
            client.clone(),
            LoadRequest {
                spec,
                mode_map: BTreeMap::new(),
                cached: Some(cached_tree),
                view: ViewKind::Run,
                generation: 9,
            },
            tx,
            cancel.child_token(),
        );
        let evs = recv_until(&mut rx, |e| matches!(e, AppEvent::DiscoveryDone { .. })).await;
        assert!(evs.iter().any(
            |e| matches!(e, AppEvent::ScopeResolved { generation: 9, tree } if tree.projects.len() == 1)
        ));
        assert!(evs.iter().any(
            |e| matches!(e, AppEvent::DiscoveryDone { generation: 9, rows, .. } if rows.len() == 1)
        ));
        assert!(crm_only.received_requests().await.unwrap().is_empty());
        unsafe { std::env::set_var("KCTL_CRM_ENDPOINT", prev_crm) };

        // --- cancellation: a cancelled token yields no terminal event ---
        let (tx, mut rx) = mpsc::channel(64);
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        spawn_monitor(
            client.clone(),
            run_target(),
            Range::H1,
            None,
            7,
            tx,
            cancelled,
        );
        let evs = recv_until(&mut rx, |e| matches!(e, AppEvent::MonitorData { .. })).await;
        assert!(
            !evs.iter()
                .any(|e| matches!(e, AppEvent::MonitorData { generation: 7, .. }))
        );
    }

    #[tokio::test]
    async fn secrets_add_version_file_worker_reads_async_and_plans_sha256_only() {
        let dir =
            std::env::temp_dir().join(format!("kctl-secrets-tui-test-{}", std::process::id()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let file = dir.join("payload.bin");
        let raw_secret = b"demo-not-real-secret-bytes-999";
        tokio::fs::write(&file, raw_secret).await.unwrap();

        let client = Arc::new(
            GcpClient::new(Arc::new(TokenProvider::static_token("tok")), None)
                .await
                .unwrap(),
        );
        let cancel = CancellationToken::new();

        // Missing file produces a clean Err without panicking.
        let (tx, mut rx) = mpsc::channel(8);
        spawn_secrets_plan_add_version_file(
            client.clone(),
            "demo-proj".into(),
            "demo-secret".into(),
            dir.join("missing-file.bin").to_string_lossy().into_owned(),
            1,
            tx,
            cancel.child_token(),
        );
        let ev = rx.recv().await.unwrap();
        assert!(matches!(
            ev,
            AppEvent::SecretsPlanReady {
                generation: 1,
                result: Err(_)
            }
        ));

        // Existing file reads async via tokio::fs::read; mock Secret Manager GET metadata.
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(
                "/v1/projects/demo-proj/secrets/demo-secret",
            ))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "name": "projects/demo-proj/secrets/demo-secret",
                    "replication": { "automatic": {} }
                })),
            )
            .mount(&server)
            .await;
        let prev_sm = std::env::var("KCTL_SECRETMANAGER_ENDPOINT").ok();
        unsafe { std::env::set_var("KCTL_SECRETMANAGER_ENDPOINT", server.uri()) };

        let (tx, mut rx) = mpsc::channel(8);
        spawn_secrets_plan_add_version_file(
            client,
            "demo-proj".into(),
            "demo-secret".into(),
            file.to_string_lossy().into_owned(),
            2,
            tx,
            cancel,
        );
        let ev = rx.recv().await.unwrap();

        match prev_sm {
            Some(v) => unsafe { std::env::set_var("KCTL_SECRETMANAGER_ENDPOINT", v) },
            None => unsafe { std::env::remove_var("KCTL_SECRETMANAGER_ENDPOINT") },
        }

        if let AppEvent::SecretsPlanReady {
            generation: 2,
            result: Ok(plan),
        } = ev
        {
            let serialized = serde_json::to_string(&plan.changes).unwrap();
            assert!(!serialized.contains("demo-not-real-secret-bytes-999"));
            assert!(serialized.contains("sha256") || serialized.contains("30"));
        } else {
            panic!("expected Ok(plan) from local file add_version dry-run, got {ev:?}");
        }

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }
}
