//! Bounded-concurrency two-stage 2D `(account, region)` discovery driver.
//!
//! Stage 1: runs [FleetIndex::search] across `scope.fleet_roots`. When the
//! index succeeds and reports `complete: true`, collapses hits into concrete
//! [ScanTarget]s via `FleetSearchBatch::matched_targets`. When denied,
//! disabled, or incomplete, records a non-fatal [CloudScopeWarning] and falls
//! back to `scope.scan_targets(&opts.regions)`.
//!
//! Stage 2: fans out live hydration over `targets` with bounded concurrency
//! (pure async `buffer_unordered` + `Semaphore`, zero worker threads), emitting
//! [DiscoveryProgress] over `tokio::sync::mpsc`. Per-target errors become
//! non-fatal warnings so sibling accounts/regions always complete.

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;

use futures::stream::{self, StreamExt};
use tokio::sync::{Semaphore, mpsc};

use crate::error::CloudError;
use crate::index::{FleetFilter, FleetIndex};
use crate::scope::{CloudScopeTree, CloudScopeWarning, ScanTarget};
use crate::view::DiscoveryProgress;

pub const DEFAULT_DISCOVER_CONCURRENCY: usize = 16;

/// Options for [two_stage_discover_2d].
#[derive(Debug, Clone)]
pub struct Discover2dOptions {
    /// Fallback regions used when the fleet index is absent, denied, or incomplete.
    pub regions: Vec<String>,
    /// True for regional endpoints (AWS EC2/RDS, HWC ECS/RDS); false for
    /// account/subscription-wide endpoints.
    pub regional: bool,
    /// Maximum concurrent target hydration calls.
    pub concurrency: usize,
}

impl Default for Discover2dOptions {
    fn default() -> Self {
        Self {
            regions: Vec::new(),
            regional: true,
            concurrency: DEFAULT_DISCOVER_CONCURRENCY,
        }
    }
}

/// Aggregated result of a two-stage 2D discovery run.
#[derive(Debug)]
pub struct Discover2dResult<T> {
    pub items: Vec<T>,
    pub scanned_targets: Vec<ScanTarget>,
    pub warnings: Vec<CloudScopeWarning>,
    pub used_fleet_index: bool,
}

/// Run two-stage 2D discovery: optional `FleetIndex` pre-filter followed by
/// bounded-concurrency hydration over concrete `ScanTarget`s.
pub async fn two_stage_discover_2d<T, F, Fut>(
    scope: &CloudScopeTree,
    index: Option<&dyn FleetIndex>,
    filter: &FleetFilter,
    opts: &Discover2dOptions,
    progress_tx: Option<&mpsc::Sender<DiscoveryProgress>>,
    hydrate_target: F,
) -> Result<Discover2dResult<T>, CloudError>
where
    F: Fn(ScanTarget) -> Fut,
    Fut: Future<Output = Result<Vec<T>, CloudError>>,
{
    let mut warnings = Vec::new();
    let mut used_fleet_index = false;

    let targets: Vec<ScanTarget> = match (index, scope.fleet_roots.is_empty()) {
        (Some(idx), false) => {
            match idx.search(&scope.fleet_roots, filter).await {
                Ok(batch) => {
                    for w in &batch.warnings {
                        emit(
                            progress_tx,
                            DiscoveryProgress::Warning {
                                scope: w.scope.clone(),
                                message: w.message.clone(),
                            },
                        )
                        .await;
                    }
                    warnings.extend(batch.warnings.clone());

                    let matched = batch.matched_targets(scope, opts.regional);
                    emit(
                        progress_tx,
                        DiscoveryProgress::FleetPreFilter {
                            resource_types: filter.resource_types.clone(),
                            matched_targets: matched.len(),
                        },
                    )
                    .await;

                    if batch.complete {
                        used_fleet_index = true;
                        matched
                    } else {
                        let msg = "fleet index reported incomplete coverage; falling back to full scope scan".to_string();
                        warnings.push(CloudScopeWarning {
                            scope: idx.provider().id().to_string(),
                            message: msg.clone(),
                        });
                        emit(
                            progress_tx,
                            DiscoveryProgress::Warning {
                                scope: idx.provider().id().to_string(),
                                message: msg,
                            },
                        )
                        .await;
                        let mut union: BTreeSet<ScanTarget> = matched.into_iter().collect();
                        union.extend(scope.scan_targets(&opts.regions));
                        union.into_iter().collect()
                    }
                }
                Err(err) => {
                    let msg =
                        format!("fleet index unavailable ({err}); falling back to full scope scan");
                    warnings.push(CloudScopeWarning {
                        scope: idx.provider().id().to_string(),
                        message: msg.clone(),
                    });
                    emit(
                        progress_tx,
                        DiscoveryProgress::Warning {
                            scope: idx.provider().id().to_string(),
                            message: msg,
                        },
                    )
                    .await;
                    scope.scan_targets(&opts.regions)
                }
            }
        }
        _ => scope.scan_targets(&opts.regions),
    };

    let concurrency = opts.concurrency.max(1);
    let sem = Arc::new(Semaphore::new(concurrency));
    let hydrate_ref = &hydrate_target;

    let mut results = stream::iter(targets.iter().cloned().map(|target| {
        let sem = Arc::clone(&sem);
        async move {
            let _permit = sem.acquire_owned().await.ok();
            let res = hydrate_ref(target.clone()).await;
            (target, res)
        }
    }))
    .buffer_unordered(concurrency);

    let mut items = Vec::new();
    while let Some((target, res)) = results.next().await {
        match res {
            Ok(mut chunk) => {
                let count = chunk.len();
                items.append(&mut chunk);
                emit(
                    progress_tx,
                    DiscoveryProgress::Chunk {
                        target,
                        items: count,
                    },
                )
                .await;
            }
            Err(err) => {
                let scope_label = target.to_string();
                let message = err.to_string();
                warnings.push(CloudScopeWarning {
                    scope: scope_label.clone(),
                    message: message.clone(),
                });
                emit(
                    progress_tx,
                    DiscoveryProgress::Warning {
                        scope: scope_label,
                        message,
                    },
                )
                .await;
            }
        }
    }

    drop(results);
    emit(progress_tx, DiscoveryProgress::Done { total: items.len() }).await;

    Ok(Discover2dResult {
        items,
        scanned_targets: targets,
        warnings,
        used_fleet_index,
    })
}

async fn emit(tx: Option<&mpsc::Sender<DiscoveryProgress>>, ev: DiscoveryProgress) {
    if let Some(tx) = tx {
        let _ = tx.send(ev).await;
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::Value;

    use super::*;
    use crate::error::ErrorKind;
    use crate::index::{FleetSearchBatch, ResourceLocator};
    use crate::provider::CloudProvider;
    use crate::scope::{AccountNode, FleetScope};
    use crate::view::BoxFuture;

    struct StubIndex {
        mode: StubMode,
    }

    enum StubMode {
        Complete(Vec<ResourceLocator>),
        Incomplete(Vec<ResourceLocator>),
        Denied,
    }

    impl FleetIndex for StubIndex {
        fn provider(&self) -> CloudProvider {
            CloudProvider::Aws
        }
        fn search<'a>(
            &'a self,
            _roots: &'a [FleetScope],
            _filter: &'a FleetFilter,
        ) -> BoxFuture<'a, Result<FleetSearchBatch, CloudError>> {
            Box::pin(async move {
                match &self.mode {
                    StubMode::Complete(items) => Ok(FleetSearchBatch {
                        items: items.clone(),
                        warnings: vec![],
                        complete: true,
                    }),
                    StubMode::Incomplete(items) => Ok(FleetSearchBatch {
                        items: items.clone(),
                        warnings: vec![],
                        complete: false,
                    }),
                    StubMode::Denied => Err(CloudError {
                        provider: CloudProvider::Aws,
                        kind: ErrorKind::PermissionDenied,
                        status: 403,
                        reason: Some("AccessDeniedException".into()),
                        message: "RE2 denied".into(),
                        details: vec![],
                        minute_quota: false,
                    }),
                }
            })
        }
    }

    fn test_scope() -> CloudScopeTree {
        CloudScopeTree {
            provider: Some(CloudProvider::Aws),
            roots: vec![],
            accounts: vec![
                AccountNode {
                    id: "111111111111".into(),
                    aliases: vec![],
                    display_name: "acct-a".into(),
                    ancestry_path: vec![],
                    ancestry_ids: vec![],
                    tags: BTreeMap::new(),
                    inferred_mode: None,
                    status: "ACTIVE".into(),
                    provider_data: Value::Null,
                },
                AccountNode {
                    id: "222222222222".into(),
                    aliases: vec![],
                    display_name: "acct-b".into(),
                    ancestry_path: vec![],
                    ancestry_ids: vec![],
                    tags: BTreeMap::new(),
                    inferred_mode: None,
                    status: "ACTIVE".into(),
                    provider_data: Value::Null,
                },
            ],
            fleet_roots: vec![FleetScope {
                path: "o-root".into(),
                region: Some("us-east-1".into()),
            }],
            warnings: vec![],
        }
    }

    #[tokio::test]
    async fn complete_index_prunes_targets_to_matched_pairs() {
        let scope = test_scope();
        let idx = StubIndex {
            mode: StubMode::Complete(vec![ResourceLocator {
                provider: CloudProvider::Aws,
                account: "111111111111".into(),
                region: "us-east-1".into(),
                resource_type: "ec2:instance".into(),
                name: "i-1".into(),
                id: "arn:aws:ec2:us-east-1:111111111111:instance/i-1".into(),
                tags: BTreeMap::new(),
                provider_data: Value::Null,
            }]),
        };
        let opts = Discover2dOptions {
            regions: vec!["us-east-1".into(), "ap-southeast-1".into()],
            regional: true,
            concurrency: 4,
        };
        let (tx, mut rx) = mpsc::channel(16);
        let res = two_stage_discover_2d(
            &scope,
            Some(&idx),
            &FleetFilter::default(),
            &opts,
            Some(&tx),
            |t| async move { Ok(vec![t.to_string()]) },
        )
        .await
        .unwrap();
        drop(tx);

        assert!(res.used_fleet_index);
        assert_eq!(res.scanned_targets.len(), 1);
        assert_eq!(res.items, vec!["111111111111/us-east-1"]);
        assert!(res.warnings.is_empty());

        let mut events = Vec::new();
        while let Some(ev) = rx.recv().await {
            events.push(ev);
        }
        assert!(
            events
                .iter()
                .any(|e| matches!(e, DiscoveryProgress::Done { total: 1 }))
        );
    }

    #[tokio::test]
    async fn denied_index_falls_back_to_full_2d_matrix_and_preserves_sibling_warnings() {
        let scope = test_scope();
        let idx = StubIndex {
            mode: StubMode::Denied,
        };
        let opts = Discover2dOptions {
            regions: vec!["us-east-1".into(), "ap-southeast-1".into()],
            regional: true,
            concurrency: 4,
        };
        let res = two_stage_discover_2d(
            &scope,
            Some(&idx),
            &FleetFilter::default(),
            &opts,
            None,
            |t| async move {
                if t.account == "222222222222" && t.region.as_deref() == Some("ap-southeast-1") {
                    return Err(CloudError {
                        provider: CloudProvider::Aws,
                        kind: ErrorKind::PermissionDenied,
                        status: 403,
                        reason: Some("UnauthorizedOperation".into()),
                        message: "denied".into(),
                        details: vec![],
                        minute_quota: false,
                    });
                }
                Ok(vec![t.to_string()])
            },
        )
        .await
        .unwrap();

        assert!(!res.used_fleet_index);
        assert_eq!(res.scanned_targets.len(), 4);
        assert_eq!(res.items.len(), 3);
        assert_eq!(res.warnings.len(), 2);
    }

    #[tokio::test]
    async fn incomplete_index_warns_and_unions_fallback_targets() {
        let scope = test_scope();
        let idx = StubIndex {
            mode: StubMode::Incomplete(vec![]),
        };
        let opts = Discover2dOptions {
            regions: vec!["us-east-1".into()],
            regional: true,
            concurrency: 2,
        };
        let res = two_stage_discover_2d(
            &scope,
            Some(&idx),
            &FleetFilter::default(),
            &opts,
            None,
            |t| async move { Ok(vec![t.to_string()]) },
        )
        .await
        .unwrap();

        assert!(!res.used_fleet_index);
        assert_eq!(res.scanned_targets.len(), 2);
        assert_eq!(res.warnings.len(), 1);
    }
}
