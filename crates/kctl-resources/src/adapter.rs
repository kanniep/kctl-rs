//! ResourceAdapter contract: multi-scope discovery, inspection, planning, apply.

use std::future::Future;
use std::sync::Arc;

use futures::future::join_all;
use serde::Serialize;
use tokio::sync::{Semaphore, mpsc};

use kctl_core::scope::{CaiScope, ScopeTree};
use kctl_gcp::lro::OperationEvent;
use kctl_gcp::{GcpApiError, GcpClient};

use crate::cai::{CaiAdapter, CaiFilter};

use crate::plan::{ApplyOptions, BatchMutationReport, PlannedChange, ResourceId};

/// Minimum surface every discovered resource item exposes to shared UI/rendering.
pub trait ResourceSummary: Serialize + Send + Sync {
    fn resource_id(&self) -> ResourceId;
    fn project(&self) -> String {
        self.resource_id().project
    }
}

/// Progress events emitted during multi-scope discovery (TUI drawer / CLI stderr).
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum DiscoveryEvent {
    ScopeResolved {
        projects: usize,
        warnings: usize,
    },
    CaiPreFilter {
        asset_types: Vec<String>,
        matched_projects: usize,
    },
    Chunk {
        project: String,
        items: usize,
    },
    Warning {
        scope: String,
        message: String,
    },
    Done {
        total: usize,
    },
}

/// Discovery output: items + non-fatal warnings + the projects actually scanned.
#[derive(Debug, Clone, Serialize)]
pub struct DiscoveryBatch<T: Serialize> {
    pub items: Vec<T>,
    pub projects: Vec<String>,
    pub warnings: Vec<String>,
}

/// Every resource family implements this contract so CLI and TUI share one engine.
///
/// Two-stage multi-scope discovery (docs/plan/03): CAI pre-filter pinpoints which
/// projects host the resource family, then live service APIs hydrate real-time
/// state only for those projects. CAI-disabled scopes fall back to project fan-out.
pub trait ResourceAdapter: Send + Sync {
    type Item: ResourceSummary;
    type Filter: Default + Send + Sync;
    type Mutation: Send + Sync;

    /// Adapter kind (cai | run | sql | redis | alloydb).
    fn kind(&self) -> &'static str;
    /// Command-palette aliases (e.g. ["sql", "cloudsql"]).
    fn aliases(&self) -> &[&'static str];
    /// CAI asset types used for the fast pre-discovery stage.
    fn cai_asset_types(&self) -> &[&'static str];

    fn discover(
        &self,
        client: &GcpClient,
        scope: &ScopeTree,
        filter: &Self::Filter,
        events: Option<&mpsc::Sender<DiscoveryEvent>>,
    ) -> impl Future<Output = Result<DiscoveryBatch<Self::Item>, GcpApiError>> + Send;

    fn inspect_raw(
        &self,
        client: &GcpClient,
        item: &Self::Item,
    ) -> impl Future<Output = Result<serde_json::Value, GcpApiError>> + Send;

    /// Pure dry-run planning: no writes, no network required beyond cached state.
    fn plan_mutation(
        &self,
        targets: &[Self::Item],
        mutation: &Self::Mutation,
    ) -> Result<Vec<PlannedChange>, GcpApiError>;

    fn apply_mutation(
        &self,
        client: &GcpClient,
        targets: &[Self::Item],
        mutation: &Self::Mutation,
        opts: ApplyOptions,
        ops_tx: mpsc::Sender<OperationEvent>,
    ) -> impl Future<Output = Result<BatchMutationReport, GcpApiError>> + Send;
}

/// Bounded concurrency for the per-project live-hydration fan-out.
pub(crate) const DISCOVERY_CONCURRENCY: usize = 16;

/// Run a scope-level CAI `searchAllResources?readMask=*` pre-filter when the scope
/// has Org/Folder roots and the roots haven't been marked denied earlier in this
/// session. Returns `Some(batch)` on success, or `None` (with any non-fatal warning)
/// when callers should fall back to direct per-project fan-out.
pub(crate) async fn cai_prefilter(
    client: &GcpClient,
    cai_base: &str,
    scope: &ScopeTree,
    asset_types: &[String],
) -> (Option<DiscoveryBatch<crate::cai::CaiAsset>>, Vec<String>) {
    let mut warnings = Vec::new();
    let all_project_roots = !scope.cai_roots.is_empty()
        && scope
            .cai_roots
            .iter()
            .all(|r| matches!(r, CaiScope::Project(_)));
    if all_project_roots || scope.cai_roots.is_empty() {
        return (None, warnings);
    }
    if scope
        .cai_roots
        .iter()
        .all(|r| client.is_cai_denied(&r.as_path()))
    {
        return (None, warnings);
    }

    let cai = CaiAdapter {
        cai_base: Some(cai_base.to_string()),
    };
    let cf = CaiFilter {
        asset_types: asset_types.to_vec(),
        ..Default::default()
    };
    match cai.discover(client, scope, &cf, None).await {
        Ok(batch) => {
            if batch.warnings.len() >= scope.cai_roots.len() {
                for r in &scope.cai_roots {
                    client.mark_cai_denied(&r.as_path());
                }
                warnings.push(format!(
                    "CAI pre-filter unavailable ({} root(s) denied/disabled) — falling back to project fan-out",
                    batch.warnings.len()
                ));
                (None, warnings)
            } else {
                warnings.extend(batch.warnings.clone());
                (Some(batch), warnings)
            }
        }
        Err(e) => {
            for r in &scope.cai_roots {
                client.mark_cai_denied(&r.as_path());
            }
            warnings.push(format!(
                "CAI pre-filter: {e} — falling back to project fan-out"
            ));
            (None, warnings)
        }
    }
}

/// Shared two-stage multi-scope discovery scaffolding (docs/plan/03):
/// CAI pre-filter pinpoints projects hosting the resource family, then a bounded
/// per-project fan-out hydrates live state. Full CAI denial falls back to the
/// CRM-resolved project list. Returns (projects, items, warnings); the caller
/// applies its own client-side filtering/sorting and emits DiscoveryEvent::Done.
///
/// list_project is a factory returning a lazy future per project (created up
/// front, awaited only after a semaphore permit is acquired — so the concurrency
/// bound holds). Generic over the item type T so every adapter shares this path.
pub(crate) async fn two_stage_discover<T, F, Fut>(
    client: &GcpClient,
    cai_base: &str,
    scope: &ScopeTree,
    asset_types: Vec<String>,
    events: Option<&mpsc::Sender<DiscoveryEvent>>,
    list_project: F,
) -> (Vec<String>, Vec<T>, Vec<String>)
where
    T: Send,
    F: Fn(String) -> Fut,
    Fut: Future<Output = (Vec<T>, Vec<String>)> + Send,
{
    let scope_projects = || {
        scope
            .projects
            .iter()
            .map(|p| p.project_id.clone())
            .collect::<Vec<_>>()
    };
    let (cai_batch, mut warnings) = cai_prefilter(client, cai_base, scope, &asset_types).await;
    let mut projects: Vec<String> = match cai_batch {
        Some(batch) => batch
            .projects
            .into_iter()
            .filter(|p| p != "unknown")
            .collect(),
        None => scope_projects(),
    };
    projects.sort();
    projects.dedup();
    if let Some(tx) = events {
        let _ = tx
            .send(DiscoveryEvent::CaiPreFilter {
                asset_types,
                matched_projects: projects.len(),
            })
            .await;
    }

    let sem = Arc::new(Semaphore::new(DISCOVERY_CONCURRENCY));
    let futs: Vec<_> = projects
        .iter()
        .map(|p| {
            let sem = sem.clone();
            let p = p.clone();
            let fut = list_project(p.clone());
            async move {
                let _permit = sem.acquire().await.expect("semaphore closed");
                let (items, warns) = fut.await;
                if let Some(tx) = events {
                    let _ = tx
                        .send(DiscoveryEvent::Chunk {
                            project: p.clone(),
                            items: items.len(),
                        })
                        .await;
                }
                (items, warns)
            }
        })
        .collect();
    let mut items: Vec<T> = Vec::new();
    for (mut res, warns) in join_all(futs).await {
        items.append(&mut res);
        warnings.extend(warns);
    }
    (projects, items, warnings)
}
