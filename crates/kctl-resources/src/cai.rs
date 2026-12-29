//! Universal CAI resource explorer adapter (read-only).
//!
//! Streams searchAllResources across every CAI root of the resolved scope
//! (org / folders / projects), normalizes results, dedups by full resource
//! name, applies client-side filters and stops early at the item limit —
//! the lazy-streaming payoff: take(N) never fetches page N+1.

use std::collections::{BTreeMap, HashSet};

use futures::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::mpsc;

use kctl_core::scope::{ProjectIndex, ScopeTree};
use kctl_gcp::cai::{CaiSearchOpts, cai_base, search_resources_stream_at};
use kctl_gcp::{GcpApiError, GcpClient};

use crate::adapter::{DiscoveryBatch, DiscoveryEvent, ResourceAdapter, ResourceSummary};
use crate::plan::{
    ApplyOptions, BatchMutationReport, ChangeDisposition, PlannedChange, ResourceId,
};

/// One normalized CAI search result (raw payload kept for the inspector).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaiAsset {
    pub asset_type: String,
    pub project: String,
    pub location: String,
    /// Short resource name (last path segment).
    pub name: String,
    pub display_name: String,
    pub full_name: String,
    pub state: String,
    pub labels: BTreeMap<String, String>,
    /// Full search result (versionedResources / additionalAttributes included).
    #[serde(skip)]
    pub raw: Value,
}

impl ResourceSummary for CaiAsset {
    fn resource_id(&self) -> ResourceId {
        ResourceId {
            provider: None,
            service: "cai".into(),
            project: self.project.clone(),
            location: self.location.clone(),
            name: self.name.clone(),
            full_name: self.full_name.clone(),
        }
    }
}

/// Discovery filter: server-side (asset types, CAI query) + client-side
/// (location, incremental text, item limit).
#[derive(Debug, Clone, Default)]
pub struct CaiFilter {
    pub asset_types: Vec<String>,
    pub query: Option<String>,
    pub location: Option<String>,
    pub text: Option<String>,
    pub limit: Option<usize>,
}

/// Read-only universal explorer. Mutations require pivoting to a service adapter.
#[derive(Debug, Clone, Default)]
pub struct CaiAdapter {
    /// Optional CAI endpoint override (tests/emulators); None = standard/env.
    pub cai_base: Option<String>,
}

impl CaiAdapter {
    /// Normalize one searchAllResources result into a CaiAsset.
    pub fn normalize(result: &Value) -> CaiAsset {
        let full_name = result
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let asset_type = result
            .get("assetType")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let project = result
            .get("project")
            .and_then(Value::as_str)
            .map(|p| p.trim_start_matches("projects/").to_string())
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| {
                parse_name_segment(&full_name, "projects/").unwrap_or_else(|| "unknown".into())
            });
        let location = result
            .get("location")
            .and_then(Value::as_str)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| parse_name_segment(&full_name, "locations/").unwrap_or_default());
        let name = full_name.rsplit('/').next().unwrap_or("").to_string();
        let display_name = result
            .get("displayName")
            .and_then(Value::as_str)
            .filter(|d| !d.is_empty())
            .unwrap_or(&name)
            .to_string();
        let state = result
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let labels = result
            .get("labels")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string()))
                    .collect()
            })
            .unwrap_or_default();
        CaiAsset {
            asset_type,
            project,
            location,
            name,
            display_name,
            full_name,
            state,
            labels,
            raw: result.clone(),
        }
    }

    fn matches(asset: &CaiAsset, filter: &CaiFilter) -> bool {
        if let Some(loc) = &filter.location
            && !loc.trim().is_empty()
            && !asset.location.eq_ignore_ascii_case(loc.trim())
        {
            return false;
        }
        if let Some(text) = &filter.text {
            let t = text.trim().to_lowercase();
            if !t.is_empty() {
                let hay = format!(
                    "{} {} {} {} {} {} {}",
                    asset.name,
                    asset.display_name,
                    asset.full_name,
                    asset.asset_type,
                    asset.project,
                    asset.location,
                    asset
                        .labels
                        .iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join(" ")
                )
                .to_lowercase();
                if !hay.contains(&t) {
                    return false;
                }
            }
        }
        true
    }
}

/// Rewrite a `projects/<from>` path segment in a CAI full resource name to
/// `projects/<to>` (segment-boundary aware). Non-matching names are unchanged.
pub fn rewrite_project_in_name(full_name: &str, from: &str, to: &str) -> String {
    if from.is_empty() || from == to {
        return full_name.to_string();
    }
    let needle = format!("projects/{from}");
    let mut out = String::with_capacity(full_name.len());
    let mut rest = full_name;
    while let Some(idx) = rest.find(&needle) {
        let end = idx + needle.len();
        let prefix_ok = idx == 0 || rest[..idx].ends_with('/');
        let suffix_ok = rest[end..].is_empty() || rest[end..].starts_with('/');
        if prefix_ok && suffix_ok {
            out.push_str(&rest[..idx]);
            out.push_str("projects/");
            out.push_str(to);
            rest = &rest[end..];
        } else {
            out.push_str(&rest[..end]);
            rest = &rest[end..];
        }
    }
    out.push_str(rest);
    out
}

/// Extract the segment following a marker like "projects/" or "locations/"
/// from a CAI full resource name (//service.googleapis.com/projects/p/...).
fn parse_name_segment(full_name: &str, marker: &str) -> Option<String> {
    let idx = full_name.find(marker)? + marker.len();
    let rest = &full_name[idx..];
    let end = rest.find('/').unwrap_or(rest.len());
    let seg = &rest[..end];
    if seg.is_empty() {
        None
    } else {
        Some(seg.to_string())
    }
}

async fn emit(events: Option<&mpsc::Sender<DiscoveryEvent>>, ev: DiscoveryEvent) {
    if let Some(tx) = events {
        let _ = tx.send(ev).await;
    }
}

fn normalize_and_resolve(result: &Value, project_index: &ProjectIndex) -> CaiAsset {
    let mut asset = CaiAdapter::normalize(result);
    // CAI reports `project` as the numeric project number; map it
    // back to the canonical project ID known to the scope in O(1).
    let resolved = project_index.resolve(&asset.project);
    if resolved != asset.project {
        let resolved = resolved.to_string();
        asset.full_name = rewrite_project_in_name(&asset.full_name, &asset.project, &resolved);
        asset.project = resolved;
    }
    asset
}

impl ResourceAdapter for CaiAdapter {
    type Item = CaiAsset;
    type Filter = CaiFilter;
    type Mutation = ();

    fn kind(&self) -> &'static str {
        "cai"
    }
    fn aliases(&self) -> &[&'static str] {
        &["cai", "resources", "assets"]
    }
    fn cai_asset_types(&self) -> &[&'static str] {
        &[] // dynamic: driven by CaiFilter.asset_types
    }

    async fn discover(
        &self,
        client: &GcpClient,
        scope: &ScopeTree,
        filter: &CaiFilter,
        events: Option<&mpsc::Sender<DiscoveryEvent>>,
    ) -> Result<DiscoveryBatch<CaiAsset>, GcpApiError> {
        let base = self.cai_base.clone().unwrap_or_else(cai_base);
        let opts = CaiSearchOpts {
            asset_types: filter.asset_types.clone(),
            query: filter.query.clone(),
            page_size: None,
        };
        let project_index = scope.project_index();
        let mut items: Vec<CaiAsset> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut projects: HashSet<String> = HashSet::new();
        let mut warnings: Vec<String> = Vec::new();
        let limit = filter.limit.filter(|n| *n > 0);

        if let Some(n) = limit {
            // Lazy sequential streaming when bounded by an explicit item limit:
            // stops immediately at N without issuing requests for later roots/pages.
            'roots: for root in &scope.cai_roots {
                let label = root.as_path();
                let mut stream = Box::pin(search_resources_stream_at(client, &base, root, &opts));
                while let Some(page) = stream.next().await {
                    match page {
                        Err(e) => {
                            let msg = format!("{label}: {e}");
                            warnings.push(msg.clone());
                            emit(
                                events,
                                DiscoveryEvent::Warning {
                                    scope: label.clone(),
                                    message: msg,
                                },
                            )
                            .await;
                            break;
                        }
                        Ok(results) => {
                            let mut added = 0usize;
                            for r in &results {
                                let asset = normalize_and_resolve(r, &project_index);
                                if !seen.insert(asset.full_name.clone()) {
                                    continue;
                                }
                                if !Self::matches(&asset, filter) {
                                    continue;
                                }
                                projects.insert(asset.project.clone());
                                items.push(asset);
                                added += 1;
                                if items.len() >= n {
                                    break;
                                }
                            }
                            emit(
                                events,
                                DiscoveryEvent::Chunk {
                                    project: label.clone(),
                                    items: added,
                                },
                            )
                            .await;
                            if items.len() >= n {
                                break 'roots;
                            }
                        }
                    }
                }
            }
        } else {
            // Bounded concurrent fan-out across CAI roots; merge in root index
            // order so items, dedup winners, and warnings remain deterministic.
            let concurrency = crate::adapter::DISCOVERY_CONCURRENCY;
            let root_futs: Vec<_> = scope
                .cai_roots
                .iter()
                .enumerate()
                .map(|(idx, root)| {
                    let base = &base;
                    let opts = &opts;
                    let project_index = &project_index;
                    async move {
                        let label = root.as_path();
                        let mut root_items = Vec::new();
                        let mut root_seen = HashSet::new();
                        let mut root_warning = None;
                        let mut stream =
                            Box::pin(search_resources_stream_at(client, base, root, opts));
                        while let Some(page) = stream.next().await {
                            match page {
                                Err(e) => {
                                    // One denied/disabled root must not abort the others.
                                    let msg = format!("{label}: {e}");
                                    root_warning = Some(msg.clone());
                                    emit(
                                        events,
                                        DiscoveryEvent::Warning {
                                            scope: label.clone(),
                                            message: msg,
                                        },
                                    )
                                    .await;
                                    break;
                                }
                                Ok(results) => {
                                    let mut added = 0usize;
                                    for r in &results {
                                        let asset = normalize_and_resolve(r, project_index);
                                        if !root_seen.insert(asset.full_name.clone()) {
                                            continue;
                                        }
                                        if !Self::matches(&asset, filter) {
                                            continue;
                                        }
                                        root_items.push(asset);
                                        added += 1;
                                    }
                                    emit(
                                        events,
                                        DiscoveryEvent::Chunk {
                                            project: label.clone(),
                                            items: added,
                                        },
                                    )
                                    .await;
                                }
                            }
                        }
                        (idx, root_items, root_warning)
                    }
                })
                .collect();
            let mut per_root: Vec<(usize, Vec<CaiAsset>, Option<String>)> =
                futures::stream::iter(root_futs)
                    .buffer_unordered(concurrency)
                    .collect()
                    .await;
            per_root.sort_by_key(|(idx, _, _)| *idx);
            for (_, root_items, root_warning) in per_root {
                if let Some(msg) = root_warning {
                    warnings.push(msg);
                }
                for asset in root_items {
                    if !seen.insert(asset.full_name.clone()) {
                        continue;
                    }
                    projects.insert(asset.project.clone());
                    items.push(asset);
                }
            }
        }
        emit(events, DiscoveryEvent::Done { total: items.len() }).await;
        let mut projects: Vec<String> = projects.into_iter().collect();
        projects.sort();
        Ok(DiscoveryBatch {
            items,
            projects,
            warnings,
        })
    }

    async fn inspect_raw(
        &self,
        _client: &GcpClient,
        item: &CaiAsset,
    ) -> Result<Value, GcpApiError> {
        // readMask=* already captured the full payload — no extra round trip.
        Ok(item.raw.clone())
    }

    fn plan_mutation(
        &self,
        targets: &[CaiAsset],
        _mutation: &(),
    ) -> Result<Vec<PlannedChange>, GcpApiError> {
        Ok(targets
            .iter()
            .map(|t| PlannedChange {
                resource_id: t.resource_id(),
                action: "none".into(),
                disposition: ChangeDisposition::NotApplicable {
                    reason: "CAI explorer is read-only — open a service view (run/sql/redis/alloydb) to mutate".into(),
                },
                fields: vec![],
            })
            .collect())
    }

    async fn apply_mutation(
        &self,
        _client: &GcpClient,
        _targets: &[CaiAsset],
        _mutation: &(),
        _opts: ApplyOptions,
        _ops_tx: mpsc::Sender<kctl_gcp::lro::OperationEvent>,
    ) -> Result<BatchMutationReport, GcpApiError> {
        Err(GcpApiError::transport("CAI explorer is read-only"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rewrite_project_in_name_maps_number_segments_only() {
        assert_eq!(
            rewrite_project_in_name(
                "//run.googleapis.com/projects/101654295629/locations/asia-southeast1/services/api",
                "101654295629",
                "app-pro"
            ),
            "//run.googleapis.com/projects/app-pro/locations/asia-southeast1/services/api"
        );
        assert_eq!(
            rewrite_project_in_name(
                "//cloudresourcemanager.googleapis.com/projects/101654295629",
                "101654295629",
                "app-pro"
            ),
            "//cloudresourcemanager.googleapis.com/projects/app-pro"
        );
        // Segment boundary: number embedded inside a longer segment is untouched.
        assert_eq!(
            rewrite_project_in_name(
                "//storage.googleapis.com/buckets/101654295629/x",
                "101654295629",
                "app-pro"
            ),
            "//storage.googleapis.com/buckets/101654295629/x"
        );
    }

    #[test]
    fn normalize_parses_name_and_fields() {
        let a = CaiAdapter::normalize(&json!({
            "name": "//run.googleapis.com/projects/app-pro/locations/asia-southeast1/services/api",
            "assetType": "run.googleapis.com/Service",
            "displayName": "api",
            "state": "ACTIVE",
            "labels": {"env": "pro"}
        }));
        assert_eq!(a.project, "app-pro");
        assert_eq!(a.location, "asia-southeast1");
        assert_eq!(a.name, "api");
        assert_eq!(a.asset_type, "run.googleapis.com/Service");
        assert_eq!(a.labels.get("env").map(String::as_str), Some("pro"));
    }

    #[test]
    fn normalize_prefers_explicit_project_and_global_location() {
        let a = CaiAdapter::normalize(&json!({
            "name": "//storage.googleapis.com/my-bucket",
            "assetType": "storage.googleapis.com/Bucket",
            "project": "projects/other-pro",
            "location": "global"
        }));
        assert_eq!(a.project, "other-pro");
        assert_eq!(a.location, "global");
        assert_eq!(a.name, "my-bucket");
    }

    #[test]
    fn text_and_location_filters() {
        let a = CaiAdapter::normalize(&json!({
            "name": "//sqladmin.googleapis.com/projects/app-pro/instances/ledger",
            "assetType": "sqladmin.googleapis.com/Instance",
            "labels": {"team": "payments"}
        }));
        let f = CaiFilter {
            text: Some("LEDGER".into()),
            ..Default::default()
        };
        assert!(CaiAdapter::matches(&a, &f));
        let f = CaiFilter {
            text: Some("team=payments".into()),
            ..Default::default()
        };
        assert!(CaiAdapter::matches(&a, &f));
        let f = CaiFilter {
            text: Some("redis".into()),
            ..Default::default()
        };
        assert!(!CaiAdapter::matches(&a, &f));
        let f = CaiFilter {
            location: Some("asia-southeast1".into()),
            ..Default::default()
        };
        assert!(!CaiAdapter::matches(&a, &f)); // no location in name -> ""
    }
}
