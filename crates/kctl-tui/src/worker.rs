//! Background load workers: async tasks on the single event loop (no threads).
//!
//! Each load resolves the CRM scope then streams CAI discovery, forwarding
//! progress as generation-tagged AppEvents. CancellationToken drops stale loads.

use std::collections::BTreeMap;
use std::sync::Arc;

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use kctl_core::scope::ScopeSpec;
use kctl_gcp::{GcpClient, ScopeResolver};
use kctl_resources::{CaiAdapter, CaiFilter, DiscoveryEvent, ResourceAdapter};

use crate::app::AppEvent;

/// Spawn a scope+discovery load. Results carry generation; the App ignores stale ones.
pub fn spawn_load(
    client: Arc<GcpClient>,
    spec: ScopeSpec,
    mode_map: BTreeMap<String, String>,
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

        let adapter = CaiAdapter::default();
        let result = adapter
            .discover(&client, &tree, &CaiFilter::default(), Some(&disc_tx))
            .await;
        drop(disc_tx);
        let _ = forwarder.await;
        if cancel.is_cancelled() {
            return;
        }
        match result {
            Ok(batch) => {
                let _ = tx
                    .send(AppEvent::DiscoveryDone {
                        generation,
                        items: batch.items,
                        warnings: batch.warnings,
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
