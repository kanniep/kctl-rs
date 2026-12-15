//! ResourceAdapter contract: multi-scope discovery, inspection, planning, apply.

use std::future::Future;

use serde::Serialize;
use tokio::sync::mpsc;

use kctl_core::scope::ScopeTree;
use kctl_gcp::lro::OperationEvent;
use kctl_gcp::{GcpApiError, GcpClient};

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
